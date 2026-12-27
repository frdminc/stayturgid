"""Unit tests for shizuku_staleness validation, parsing, and diag_redact delegation."""

from __future__ import annotations

import importlib.util
import inspect
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_MOD_UTILS_DIR = _REPO / "ansible_collections/stayturgid/android_common/plugins/module_utils"
_MOD_PATH = _MOD_UTILS_DIR / "shizuku_staleness.py"
_SPEC = importlib.util.spec_from_file_location("shizuku_staleness_unit", _MOD_PATH)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "RED", "ACTED", "]")


def test_public_constants_and_default_probe():
    assert mod.SHIZUKU_PKG == "moe.shizuku.privileged.api"
    assert mod.STALE_TOLERANCE_SEC == 30
    assert mod.STALE_YES == "yes"
    assert mod.STALE_NO == "no"
    assert mod.STALE_UNKNOWN == "unknown"

    probe = mod.staleness_probe()
    assert "'" not in probe
    assert "\n" not in probe
    assert "@PKG@" not in probe
    assert "@TOL@" not in probe
    assert mod.SHIZUKU_PKG in probe
    assert mod.staleness_probe("com.example.app", 0).count("now + 0") == 2
    assert mod.staleness_probe("com.example.app_2", 86400).count("now + 86400") == 2


@pytest.mark.parametrize(
    "bad_pkg",
    [
        None,
        123,
        True,
        False,
        b"com.example.app",
        "",
        "single",
        "1com.example.app",
        "-pkg.name",
        "com..example",
        ".com.example",
        "com.example.",
        "com.example;id",
        "com.example$(id)",
        "com.example`id`",
        "com.example'x",
        'com.example"x',
        "com.example\nid",
        "com.example id",
        "com.@TOL@.app",
        "a." + "b" * 255,
        "com.example\x00.app",
        "com.example\x07.app",
        "com.example\x1b[31m.app",
        "com.example\u202e.app",
        "com.example\u2066.app",
        "com.example\ud800.app",
        "com.example\udfff.app",
    ],
)
def test_staleness_probe_rejects_invalid_pkg(bad_pkg):
    with pytest.raises(ValueError, match="Invalid package name"):
        mod.staleness_probe(pkg=bad_pkg)


def test_staleness_probe_sanitizes_invalid_pkg_error():
    tok = _join("g", "hp_", "aaaa1111bbbb2222cccc3333")
    bad = _join("com.bad\x1b]0;title\x07\x1b[31m\u202e\ud800.", tok)
    with pytest.raises(ValueError) as exc_info:
        mod.staleness_probe(pkg=bad)
    msg = str(exc_info.value)
    assert tok not in msg
    assert "\x1b" not in msg
    assert "\u202e" not in msg
    assert "\ud800" not in msg
    assert _RED in msg


@pytest.mark.parametrize(
    "bad_tol",
    [
        True,
        False,
        30.0,
        30.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        "30",
        None,
        -1,
        86401,
        10**20,
    ],
)
def test_staleness_probe_rejects_invalid_tolerance(bad_tol):
    with pytest.raises(ValueError, match="Invalid tolerance"):
        mod.staleness_probe(tolerance=bad_tol)


def test_epoch_validation():
    assert mod._epoch("0") == 0
    assert mod._epoch("1") == 1
    assert mod._epoch("996000") == 996000
    assert mod._epoch("253402300799") == 253402300799

    for bad in (
        None,
        "",
        123,
        True,
        False,
        b"123",
        "-1",
        "+1",
        "1.5",
        " 1",
        "1 ",
        "1\n",
        "1\x00",
        "1\u202e",
        "1\ud800",
        "²",
        "٣٠",
        "9" * 13,
        "253402300800",
        "9" * 10000,
    ):
        assert mod._epoch(bad) is None


def test_parse_staleness_valid_and_edge_cases():
    out = "shizuku_server_start=996000\r\nshizuku_pkg_update=998000\r\nshizuku_server_stale=yes\r\n"
    res = mod.parse_staleness(out)
    assert res == {"stale": "yes", "server_start": 996000, "package_updated": 998000}
    res["stale"] = "mutated"
    assert mod.parse_staleness(out)["stale"] == "yes"

    assert mod.parse_staleness("shizuku_server_start=10\rshizuku_server_stale=no\r") == {
        "stale": "no",
        "server_start": 10,
        "package_updated": None,
    }
    assert mod.parse_staleness("benign warning\nshizuku_server_start=unknown\nshizuku_server_stale=no\n") == {
        "stale": "no",
        "server_start": None,
        "package_updated": None,
    }
    assert mod.parse_staleness("extra_key=ignored\nshizuku_server_stale=yes\n") == {
        "stale": "yes",
        "server_start": None,
        "package_updated": None,
    }


@pytest.mark.parametrize(
    "bad_output",
    [
        None,
        "",
        123,
        True,
        b"shizuku_server_stale=yes\n",
        ["shizuku_server_stale=yes"],
        {"shizuku_server_stale": "yes"},
        "shizuku_server_stale=yes\x00",
        "shizuku_server_stale=yes\ud800",
        "shizuku_server_stale=yes\udfff",
        "shizuku_server_stale=yes\u202e",
        "shizuku_server_stale=yes\u200b",
        "shizuku_server_stale=yes\ufeff",
        "shizuku_server_stale=yes\x1b[0m",
        "shizuku_server_stale=yes\x07",
        "shizuku_server_stale=no\x0bshizuku_server_stale=yes",
        "shizuku_server_stale=no\x0cshizuku_server_stale=yes",
        "shizuku_server_stale=no\x85shizuku_server_stale=yes",
        "shizuku_server_stale=no\u2028shizuku_server_stale=yes",
        "shizuku_server_stale=no\u2029shizuku_server_stale=yes",
        "shizuku_server_stale=no\nshizuku_server_stale=yes\n",
        "shizuku_server_stale=yes\nshizuku_server_stale=yes\n",
        "a=b\n" * 520 + "shizuku_server_stale=yes\n",
        "x" * 65537,
    ],
)
def test_parse_staleness_fails_closed(bad_output):
    assert mod.parse_staleness(bad_output) == {
        "stale": "unknown",
        "server_start": None,
        "package_updated": None,
    }


def test_parse_staleness_rejects_duplicate_and_bad_epochs():
    out = "shizuku_server_start=100\nshizuku_server_start=200\nshizuku_pkg_update=" + "9" * 5000 + "\n"
    assert mod.parse_staleness(out) == {"stale": "unknown", "server_start": None, "package_updated": None}
    out2 = "shizuku_server_start=٣٠\nshizuku_pkg_update=²\nshizuku_server_stale=no\n"
    assert mod.parse_staleness(out2) == {"stale": "no", "server_start": None, "package_updated": None}


def test_sanitize_diag_delegates_to_diag_redact(monkeypatch):
    source_file = inspect.getsourcefile(mod._sanitize_diagnostic)
    assert source_file is not None
    assert Path(source_file).resolve() == (_MOD_UTILS_DIR / "diag_redact.py").resolve()

    assert mod._sanitize_diag(b"ok\xff\xfe", max_len=10) == "ok\ufffd\ufffd"
    assert mod._sanitize_diag(12345, max_len=10) == "12345"
    assert mod._sanitize_diag("hello", max_len=0) == ""
    with pytest.raises(ValueError, match="max_len"):
        mod._sanitize_diag("x", max_len=True)
    with pytest.raises(ValueError, match="max_len"):
        mod._sanitize_diag("x", max_len=-1)

    sample = "ab " + _RED + " cd"
    trunc = mod._sanitize_diag(sample, max_len=7)
    assert trunc == "ab ..."
    assert "[RE" not in trunc

    calls: list[tuple[object, int | None]] = []

    def _spy(value: object, *, max_len: int | None = None) -> str:
        calls.append((value, max_len))
        return "delegated"

    monkeypatch.setattr(mod, "_sanitize_diagnostic", _spy)
    assert mod._sanitize_diag("probe-msg", max_len=42) == "delegated"
    with pytest.raises(ValueError, match="delegated"):
        mod.staleness_probe(pkg="com.bad;id")
    assert calls == [("probe-msg", 42), ("com.bad;id", 256)]


def test_staleness_probe_redacts_x_amz_signature_standalone_and_query():
    sig_standalone = "a" * 64
    with pytest.raises(ValueError) as exc_standalone:
        mod.staleness_probe(pkg=_join("X-Amz-Signature=", sig_standalone))
    msg_standalone = str(exc_standalone.value)
    assert sig_standalone not in msg_standalone
    assert _join("X-Amz-Signature=", _RED) in msg_standalone

    sig_query = "b" * 64
    query_pkg = _join(
        "https://example.com/obj?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=",
        sig_query,
        "&foo=bar",
    )
    with pytest.raises(ValueError) as exc_query:
        mod.staleness_probe(pkg=query_pkg)
    msg_query = str(exc_query.value)
    assert sig_query not in msg_query
    assert _join("X-Amz-Signature=", _RED, "&foo=bar") in msg_query

    sig_ansi = "c" * 64
    with pytest.raises(ValueError) as exc_ansi:
        mod.staleness_probe(pkg=_join("X-Amz\x1b[31m-Signature=", sig_ansi))
    msg_ansi = str(exc_ansi.value)
    assert sig_ansi not in msg_ansi
    assert _join("X-Amz-Signature=", _RED) in msg_ansi

    sig_quoted = "d" * 32
    assert mod._sanitize_diag(_join('x-amz-signature="', sig_quoted, '"')) == _join('x-amz-signature="', _RED, '"')
    assert mod._sanitize_diag(_join(r"\"X-Amz-Signature\": \"", sig_quoted, r"\"")) == _join(
        r"\"X-Amz-Signature\": \"",
        _RED,
        r"\"",
    )
    assert mod._sanitize_diag(_join("X-Amz-Signature=", _RED)) == _join("X-Amz-Signature=", _RED)
    assert mod._sanitize_diag("X-Amz-Signature=${SIG}") == "X-Amz-Signature=${SIG}"
    assert mod._sanitize_diag("X-Amz-Signature=") == "X-Amz-Signature="
    assert mod._sanitize_diag(_join("fooX-Amz-Signature=", "e" * 16)) == _join("fooX-Amz-Signature=", "e" * 16)
    assert mod._sanitize_diag(_join("X-Amz-Signature=", "f" * 64).encode("ascii")) == _join(
        "X-Amz-Signature=",
        _RED,
    )
    # Oversized value spanning _MAX_PRE_SCAN_CHARS must not leak tail bytes.
    oversized = _join("X-Amz-Signature=", "g" * 70000)
    assert mod._sanitize_diag(oversized, max_len=512) == _join("X-Amz-Signature=", _RED)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Bearer\nsamplecredential", _join("Bearer ", _RED)),
        ("Bearer\r\nsamplecredential", _join("Bearer ", _RED)),
        ("Bearer\rsamplecredential", _join("Bearer ", _RED)),
        ("Bearer\u2028samplecredential", _join("Bearer ", _RED)),
        ("Bearer\u2029samplecredential", _join("Bearer ", _RED)),
        ("Bearer\ntoken\nsamplecredential", _join("Bearer token ", _RED)),
        ("Bearer\ttoken\nsamplecredential", _join("Bearer token ", _RED)),
        ("Bearer\x1b[31m\nsamplecredential", _join("Bearer ", _RED)),
        ('Bearer\n"samplecredential"', _join('Bearer "', _RED, '"')),
        ("Authorization: Bearer\nsamplecredential", _join("Authorization: Bearer ", _RED)),
        ("Basic\ndGVzdDpkZW1v", _join("Basic ", _RED)),
        ("Basic\r\ndGVzdDpkZW1v", _join("Basic ", _RED)),
        ("Basic\rhelloWorld123", _join("Basic ", _RED)),
        ("Basic\u2028helloWorld123", _join("Basic ", _RED)),
        ("Basic\x1b[31m\nhelloWorld123", _join("Basic ", _RED)),
        (b"Bearer\nsamplecredential", _join("Bearer ", _RED)),
        (b"Basic\nhelloWorld123", _join("Basic ", _RED)),
        ("Bearer\ntoken", "Bearer token"),
        ("Bearer\n" + _RED, _join("Bearer ", _RED)),
        ("Basic\njustword", "Basic justword"),
        ("Basic\noverview", "Basic overview"),
    ],
)
def test_sanitize_diag_auth_newline_first_pass_and_idempotent(raw, expected):
    first = mod._sanitize_diag(raw)
    second = mod._sanitize_diag(first)
    assert first == expected
    assert second == first


def test_staleness_probe_redacts_newline_separated_bearer_and_basic():
    bearer_cred = "samplecredential"
    with pytest.raises(ValueError) as exc_bearer:
        mod.staleness_probe(pkg=_join("Bearer\n", bearer_cred))
    msg_bearer = str(exc_bearer.value)
    assert bearer_cred not in msg_bearer
    assert _join("Bearer ", _RED) in msg_bearer

    basic_cred = "helloWorld123"
    with pytest.raises(ValueError) as exc_basic:
        mod.staleness_probe(pkg=_join("Basic\n", basic_cred))
    msg_basic = str(exc_basic.value)
    assert basic_cred not in msg_basic
    assert _join("Basic ", _RED) in msg_basic
