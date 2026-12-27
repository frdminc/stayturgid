"""Unit tests for control/bin/update_monitor.py — dependency-free version compare."""

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _load_module():
    path = REPO / "control" / "bin" / "update_monitor.py"
    spec = importlib.util.spec_from_file_location("update_monitor", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["update_monitor"] = module
    spec.loader.exec_module(module)
    return module


um = _load_module()


def test_equal_dotted_versions_no_update():
    assert um.versions_differ("1.2.3", "1.2.3") is False


def test_zero_padding_equivalence_no_false_positive():
    """The bug this fix addresses: "1.2" and "1.2.0" are the same version."""
    assert um.versions_differ("1.2", "1.2.0") is False
    assert um.versions_differ("1.2.0", "1.2") is False


def test_numeric_ordering_still_detects_real_differences():
    assert um.versions_differ("1.2.3", "1.2.4") is True
    assert um.versions_differ("1.9.0", "1.10.0") is True  # not a string-lexical trap
    assert um.versions_differ("0.91.1", "0.91.4") is True


def test_calver_style_tags_compare_correctly():
    assert um.versions_differ("2026.7.20", "2026.7.20") is False
    assert um.versions_differ("2026.7.20", "2026.7.21") is True


def test_non_numeric_segments_fall_back_to_string_inequality():
    """A tag that doesn't parse as dotted integers must never raise — just
    fall back to plain string comparison."""
    assert um.versions_differ("1.2.3-rc1", "1.2.3-rc1") is False
    assert um.versions_differ("1.2.3-rc1", "1.2.3-rc2") is True
    assert um.versions_differ("v1.2.3", "1.2.3") is True  # caller strips "v" before calling


def test_escape_label_value_handles_prometheus_special_chars():
    assert um.escape_label_value('1.2"x') == '1.2\\"x'
    assert um.escape_label_value("a\\b\nc") == "a\\\\b\\nc"


def _fake_binary(tmp_path, output: str) -> str:
    """A stand-in binary whose --version prints `output`."""
    (tmp_path / "version.out").write_text(output + "\n")
    binary = tmp_path / "app"
    binary.write_text(f"#!/bin/sh\ncat '{tmp_path / 'version.out'}'\n")
    binary.chmod(0o755)
    return str(binary)


def test_installed_version_comes_from_the_binary_not_a_pin(tmp_path):
    """The roles install the latest release, so the monitor compares installed vs latest."""
    apps = {app["name"]: app for app in um.GITHUB_APPS}
    assert set(apps) == {"openobserve", "olivetin", "blackbox_exporter"}
    samples = {
        "openobserve": ("openobserve v1.0.4", "1.0.4"),
        "olivetin": ('level="info" msg="startup" commit="5c3d342" version="3000.17.1"', "3000.17.1"),
        "blackbox_exporter": ("blackbox_exporter, version 0.28.0 (branch: HEAD, revision: 5a059be)", "0.28.0"),
    }
    for name, (output, expected) in samples.items():
        assert um.get_installed_version(_fake_binary(tmp_path, output), apps[name]["pattern"]) == expected


def test_absent_or_unparseable_binary_reports_nothing(tmp_path):
    assert um.get_installed_version(str(tmp_path / "missing"), r"([0-9.]+)") is None
    assert um.get_installed_version(_fake_binary(tmp_path, "usage: app"), r"version ([0-9]+(?:\.[0-9]+)+)") is None


def test_fetch_github_latest_release_etag_and_304(tmp_path, monkeypatch):
    import email.message
    import io
    import json
    import urllib.error

    cache_file = tmp_path / "etag-cache.json"
    seen_headers = []

    class _FakeResp:
        def __init__(self, body: bytes, headers: dict):
            self._body = body
            self.headers = headers

        def read(self):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    calls = {"n": 0}

    def fake_urlopen(req, timeout=10):
        calls["n"] += 1
        seen_headers.append(dict(req.header_items()))
        if calls["n"] == 1:
            return _FakeResp(json.dumps({"tag_name": "v1.2.3"}).encode(), {"ETag": '"abc123"'})
        hdrs = email.message.Message()
        raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", hdrs, io.BytesIO(b""))

    monkeypatch.setattr(um.urllib.request, "urlopen", fake_urlopen)

    assert um.fetch_github_latest_release("org/repo", cache_path=str(cache_file)) == "1.2.3"
    assert "If-none-match" not in seen_headers[0]
    assert um.fetch_github_latest_release("org/repo", cache_path=str(cache_file)) == "1.2.3"
    assert seen_headers[1].get("If-none-match") == '"abc123"'


def test_fetch_github_latest_release_403_circuit_breaker(tmp_path, monkeypatch):
    import email.message
    import io
    import json
    import urllib.error

    cache_file = tmp_path / "etag-cache.json"
    cache_file.write_text(json.dumps({"org/repo": {"etag": '"e1"', "tag": "2.0.0", "backoff_until": 0, "failures": 0}}))
    calls = {"n": 0}

    def fake_urlopen(req, timeout=10):
        calls["n"] += 1
        hdrs = email.message.Message()
        hdrs["Retry-After"] = "120"
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", hdrs, io.BytesIO(b""))

    monkeypatch.setattr(um.urllib.request, "urlopen", fake_urlopen)

    # First call hits 403, records backoff, returns cached tag
    assert um.fetch_github_latest_release("org/repo", cache_path=str(cache_file)) == "2.0.0"
    assert calls["n"] == 1
    # Second call skips network while backoff is active, still returns cached tag
    assert um.fetch_github_latest_release("org/repo", cache_path=str(cache_file)) == "2.0.0"
    assert calls["n"] == 1


class _FakeResp:
    def __init__(self, body: bytes, headers=None, status: int = 200):
        self._body = body
        self.headers = headers or {}
        self.status = status

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_escape_label_value_escapes_cr_and_replaces_control_chars():
    assert um.escape_label_value("a\rb\r\nc") == "a\\rb\\r\\nc"
    assert um.escape_label_value("a\x00b\tc\x0bd\x1fe\x7ff") == "a b c d e f"


def test_versions_differ_unicode_digits_and_oversized_segments():
    assert um.versions_differ("١.٢", "1.2") is True
    assert um.versions_differ("١.٢", "١.٢") is False
    assert um.versions_differ("²", "2") is True
    # 18 ASCII digits still parse numerically
    assert um.versions_differ("0" * 17 + "1", "1") is False
    # 19 and >4300 digits fall back cleanly to string comparison without ValueError
    assert um.versions_differ("1." + "9" * 19, "1." + "0" * 18 + "9") is True
    huge = "1." + "9" * 5000
    assert um.versions_differ(huge, huge) is False
    assert um.versions_differ(huge, "1." + "8" * 5000) is True


def test_load_cache_invalid_utf8_non_dict_and_recursion_error(tmp_path, monkeypatch):
    import json

    bad_utf8 = tmp_path / "bad-utf8.json"
    bad_utf8.write_bytes(b'{"k": "ok-\xff"}')
    assert um._load_cache(bad_utf8) == {"k": "ok-\ufffd"}

    non_dict = tmp_path / "list.json"
    non_dict.write_text("[1, 2, 3]", encoding="utf-8")
    assert um._load_cache(non_dict) == {}

    malformed = tmp_path / "bad.json"
    malformed.write_text("{not-json", encoding="utf-8")
    assert um._load_cache(malformed) == {}

    assert um._load_cache(tmp_path / "missing.json") == {}

    def raise_recursion(_s):
        raise RecursionError("max depth")

    valid = tmp_path / "valid.json"
    valid.write_text('{"a": 1}', encoding="utf-8")
    monkeypatch.setattr(json, "loads", raise_recursion)
    assert um._load_cache(valid) == {}


def test_save_cache_permissions_ascii_and_flush(tmp_path, monkeypatch):
    import os
    import stat

    cache_file = tmp_path / "nested" / "cache.json"
    real_fdopen = os.fdopen
    flushed = {"count": 0}

    class _FlushSpy:
        def __init__(self, fh):
            self._fh = fh

        def write(self, data):
            return self._fh.write(data)

        def flush(self):
            flushed["count"] += 1
            return self._fh.flush()

        def __enter__(self):
            self._fh.__enter__()
            return self

        def __exit__(self, *args):
            return self._fh.__exit__(*args)

    monkeypatch.setattr(
        os, "fdopen", lambda fd, mode, encoding=None: _FlushSpy(real_fdopen(fd, mode, encoding=encoding))
    )

    um._save_cache(cache_file, {"repo": {"tag": "café"}})

    assert cache_file.exists()
    assert stat.S_IMODE(cache_file.stat().st_mode) == 0o600
    raw = cache_file.read_text(encoding="ascii")
    assert "\\u00e9" in raw
    assert flushed["count"] >= 1


def test_save_cache_closes_fd_and_unlinks_on_fchmod_or_fdopen_error(tmp_path, monkeypatch):
    import os

    cache_file = tmp_path / "cache.json"
    closed_fds = []
    real_close = os.close

    def track_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    monkeypatch.setattr(os, "close", track_close)

    def fail_fchmod(_fd, _mode):
        raise OSError("chmod failed")

    monkeypatch.setattr(os, "fchmod", fail_fchmod)
    um._save_cache(cache_file, {"a": 1})
    assert len(closed_fds) == 1
    assert list(tmp_path.iterdir()) == []

    monkeypatch.setattr(os, "fchmod", lambda _fd, _mode: None)

    def fail_fdopen(_fd, _mode, encoding=None):
        raise OSError("fdopen failed")

    monkeypatch.setattr(os, "fdopen", fail_fdopen)
    um._save_cache(cache_file, {"a": 1})
    assert len(closed_fds) == 2
    assert list(tmp_path.iterdir()) == []


def test_save_cache_does_not_double_close_fd_after_fdopen(tmp_path, monkeypatch):
    import json
    import os

    cache_file = tmp_path / "cache.json"
    closed_fds = []
    real_close = os.close

    def track_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    monkeypatch.setattr(os, "close", track_close)

    def fail_dump(*args, **kwargs):
        raise RuntimeError("dump failed")

    monkeypatch.setattr(json, "dump", fail_dump)
    try:
        um._save_cache(cache_file, {"a": 1})
        raise AssertionError("expected RuntimeError")
    except RuntimeError:
        pass
    assert closed_fds == []
    assert list(tmp_path.iterdir()) == []


def test_compute_backoff_until_validates_headers_and_caps_shift():
    now = 1_700_000_000.0
    assert um._compute_backoff_until({"Retry-After": "0"}, 1, now) == now + um.MIN_BACKOFF_SECS
    assert um._compute_backoff_until({"Retry-After": "999999"}, 1, now) == now + um.MAX_BACKOFF_SECS
    # Unicode and oversized Retry-After fall through to exponential backoff
    assert um._compute_backoff_until({"Retry-After": "١٢٠"}, 1, now) == now + um.BASE_BACKOFF_SECS
    assert um._compute_backoff_until({"Retry-After": "9" * 19}, 1, now) == now + um.BASE_BACKOFF_SECS
    assert um._compute_backoff_until({"Retry-After": "9" * 5000}, 1, now) == now + um.BASE_BACKOFF_SECS
    # Valid X-RateLimit-Reset
    assert um._compute_backoff_until({"X-RateLimit-Reset": str(int(now) + 100)}, 1, now) == now + 105
    # Unicode, oversized, and OverflowError X-RateLimit-Reset fall through
    assert um._compute_backoff_until({"X-RateLimit-Reset": "٩" * 10}, 1, now) == now + um.BASE_BACKOFF_SECS
    assert um._compute_backoff_until({"X-RateLimit-Reset": "9" * 5000}, 1, now) == now + um.BASE_BACKOFF_SECS
    assert um._compute_backoff_until({"X-RateLimit-Reset": "99999999999"}, 1, float("-inf")) == float("-inf")
    # Huge failures value is shift-capped (no giant bigint allocation)
    assert um._compute_backoff_until({}, 10**9, now) == now + um.MAX_BACKOFF_SECS
    assert um._compute_backoff_until({}, -5, now) == now + um.BASE_BACKOFF_SECS


def test_fetch_github_latest_release_rejects_invalid_repo_slugs(tmp_path, monkeypatch):
    calls = {"n": 0}

    def fail_urlopen(*args, **kwargs):
        calls["n"] += 1
        raise AssertionError("urlopen must not be called for invalid repo slug")

    monkeypatch.setattr(um.urllib.request, "urlopen", fail_urlopen)
    cache_file = tmp_path / "cache.json"
    for bad in ("../evil", "org/..", "./repo", "org/.", "org/repo/extra", "org/repo?a=1", "org/repo\n", "noslash", ""):
        assert um.fetch_github_latest_release(bad, cache_path=str(cache_file)) is None
    assert calls["n"] == 0


def test_fetch_github_latest_release_corrupt_cache_and_bad_payloads(tmp_path, monkeypatch):
    import email.message
    import io
    import json
    import urllib.error

    cache_file = tmp_path / "cache.json"
    # bool, non-finite float, oversized int, negative/bool/string failures
    for bad_backoff, bad_failures in [
        ("true", "true"),
        ("Infinity", "-3"),
        ("NaN", '"bad"'),
        ('"99999999999"', "2.5"),
        (str(10**400), "false"),
    ]:
        cache_file.write_text(
            f'{{"org.1/my_repo-2": {{"tag": "0.9.0", "backoff_until": {bad_backoff}, "failures": {bad_failures}}}}}',
            encoding="utf-8",
        )
        monkeypatch.setattr(
            um.urllib.request,
            "urlopen",
            lambda req, timeout=10: _FakeResp(b'{"tag_name": "v1.2.3", "body": "\xff"}'),
        )
        assert um.fetch_github_latest_release("org.1/my_repo-2", cache_path=str(cache_file)) == "1.2.3"

    # 403 with corrupt failures resets failures to 1
    cache_file.write_text(
        json.dumps({"org/repo": {"tag": "1.0.0", "backoff_until": 0, "failures": True}}),
        encoding="utf-8",
    )

    def raise_403(req, timeout=10):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", email.message.Message(), io.BytesIO(b""))

    monkeypatch.setattr(um.urllib.request, "urlopen", raise_403)
    assert um.fetch_github_latest_release("org/repo", cache_path=str(cache_file)) == "1.0.0"
    assert json.loads(cache_file.read_text(encoding="utf-8"))["org/repo"]["failures"] == 1

    # Non-dict payload, missing/non-string tag_name, ValueError, RecursionError
    cache_file.write_text("{}", encoding="utf-8")
    for body in (b"[1, 2]", b"{}", b'{"tag_name": 123}', b'{"tag_name": null}', b"{bad"):
        monkeypatch.setattr(um.urllib.request, "urlopen", lambda req, timeout=10, b=body: _FakeResp(b))
        assert um.fetch_github_latest_release("org/repo", cache_path=str(cache_file)) is None

    monkeypatch.setattr(um.urllib.request, "urlopen", lambda req, timeout=10: _FakeResp(b'{"tag_name": "v1.0.0"}'))
    monkeypatch.setattr(json, "loads", lambda _s: (_ for _ in ()).throw(RecursionError("deep")))
    assert um.fetch_github_latest_release("org/repo", cache_path=str(cache_file)) is None


def test_get_installed_version_handles_none_streams_encoding_and_errors(tmp_path, monkeypatch):
    import subprocess

    binary = tmp_path / "tool"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout=None, stderr="version 2.3.4")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert um.get_installed_version(str(binary), r"version ([0-9.]+)") == "2.3.4"
    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "replace"
    assert seen["timeout"] == 30

    monkeypatch.setattr(
        subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout=None, stderr=None)
    )
    assert um.get_installed_version(str(binary), r"version ([0-9.]+)") is None

    for exc in (OSError("boom"), subprocess.SubprocessError("sub"), ValueError("val")):

        def raise_exc(*args, _exc=exc, **kwargs):
            raise _exc

        monkeypatch.setattr(subprocess, "run", raise_exc)
        assert um.get_installed_version(str(binary), r"([0-9.]+)") is None


def test_get_brew_outdated_timeout_shape_guards_and_errors(monkeypatch):
    import json
    import subprocess

    seen = {}
    payload = {
        "formulae": [
            "not-a-dict",
            {"name": 123, "installed_versions": ["1.0"], "current_version": "2.0"},
            {"name": "", "installed_versions": ["1.0"], "current_version": "2.0"},
            {"name": "caddy", "installed_versions": "bad", "current_version": 99},
            {"name": "grafana", "installed_versions": [123], "current_version": "11.0"},
            {"name": "vector", "installed_versions": ["0.40"], "current_version": "0.41"},
        ]
    }

    def fake_run(cmd, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert um.get_brew_outdated() == [
        {"name": "caddy", "current": "", "latest": ""},
        {"name": "grafana", "current": "", "latest": "11.0"},
        {"name": "vector", "current": "0.40", "latest": "0.41"},
    ]
    assert seen["timeout"] == um.BREW_TIMEOUT_SEC == 60
    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "replace"

    for bad_stdout in (None, "[]", '{"formulae": {}}', '{"formulae": null}', "{bad"):
        monkeypatch.setattr(
            subprocess, "run", lambda cmd, _s=bad_stdout, **kw: subprocess.CompletedProcess(cmd, 0, stdout=_s)
        )
        assert um.get_brew_outdated() == []

    for exc in (OSError("os"), subprocess.SubprocessError("sub"), ValueError("val"), RecursionError("rec")):

        def raise_exc(*args, _exc=exc, **kwargs):
            raise _exc

        monkeypatch.setattr(subprocess, "run", raise_exc)
        assert um.get_brew_outdated() == []


def test_get_brew_installed_versions_timeout_none_stdout_and_errors(monkeypatch):
    import subprocess

    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout=None, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert um.get_brew_installed_versions(["caddy"]) == {}
    assert seen["timeout"] == um.BREW_TIMEOUT_SEC == 60
    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "replace"

    for exc in (OSError("os"), subprocess.SubprocessError("sub"), ValueError("val"), RecursionError("rec")):

        def raise_exc(*args, _exc=exc, **kwargs):
            raise _exc

        monkeypatch.setattr(subprocess, "run", raise_exc)
        assert um.get_brew_installed_versions(["caddy"]) == {}


def test_push_to_victoriametrics_validates_url_and_decodes_error(monkeypatch, caplog):
    import logging

    called = {"n": 0}

    def fail_urlopen(*args, **kwargs):
        called["n"] += 1
        raise AssertionError("urlopen must not be called for invalid vm_url")

    monkeypatch.setattr(um.urllib.request, "urlopen", fail_urlopen)
    for bad_url in ("file:///etc/passwd", "ftp://127.0.0.1/api", "http:///path", "http://:8428/api", "http://[bad/x"):
        um.push_to_victoriametrics(["m 1"], vm_url=bad_url)
    assert called["n"] == 0

    monkeypatch.setattr(um.urllib.request, "urlopen", lambda req, timeout=10: _FakeResp(b"err-\xff", status=500))
    with caplog.at_level(logging.ERROR):
        um.push_to_victoriametrics(["m 1"], vm_url="https://127.0.0.1:8428/api/v1/import/prometheus")
    assert "err-\ufffd" in caplog.text


def test_main_returns_zero_and_handles_keyboard_interrupt(monkeypatch):
    import runpy

    monkeypatch.setattr(sys, "argv", ["update_monitor.py"])
    monkeypatch.setattr(um, "get_installed_version", lambda *args: None)
    monkeypatch.setattr(um, "get_brew_outdated", lambda: [])
    monkeypatch.setattr(um, "get_brew_installed_versions", lambda *args: {})
    monkeypatch.setattr(um, "push_to_victoriametrics", lambda *args: None)
    assert um.main() == 0

    def raise_interrupt(*args):
        raise KeyboardInterrupt()

    monkeypatch.setattr(um, "get_installed_version", raise_interrupt)
    assert um.main() == 130

    import argparse

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", lambda self: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        runpy.run_path(str(REPO / "control" / "bin" / "update_monitor.py"), run_name="__main__")
        raise AssertionError("expected SystemExit(130)")
    except SystemExit as exc:
        assert exc.code == 130
