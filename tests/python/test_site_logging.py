"""Unit and hardening tests for control/lib/site_logging.py."""

from __future__ import annotations

import datetime
import json
import os
import stat
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any

import pytest

from control.lib import site_logging as sl


def _basic_url(
    scheme: str,
    userinfo: str,
    host: str,
    path: str = "",
) -> str:
    return scheme + "://" + userinfo + "@" + host + path


def _cred_pair(user: str, secret: str) -> str:
    return user + ":" + secret


def _query_url(base: str, key: str, value: str, suffix: str = "") -> str:
    return base + "?" + key + "=" + value + suffix


def _assert_no_ctrl_or_bidi(text: str) -> None:
    for ch in text:
        assert unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Zl", "Zp"), f"found forbidden char {ch!r}"


# ── Severity & API compatibility ─────────────────────────────────────────────


def test_severity_constants_and_labels() -> None:
    assert sl.EMERG == 0
    assert sl.ALERT == 1
    assert sl.CRIT == 2
    assert sl.ERR == 3
    assert sl.WARNING == 4
    assert sl.NOTICE == 5
    assert sl.INFO == 6
    assert sl.DEBUG == 7
    assert sl.ERROR == sl.ERR
    assert sl.WARN == sl.WARNING
    assert sl.severity_label(sl.INFO) == "INFO"
    assert sl.severity_label(sl.ERR) == "ERR"
    assert sl.severity_label(99) == "UNKNOWN"
    bad_bool: Any = True
    assert sl.severity_label(bad_bool) == "UNKNOWN"


# ── ANSI stripper ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("\x1b7ok", "ok"),
        ("\x1b !bok", "ok"),
        ("\x1b[123", ""),
        ("\x9b123", ""),
        ("\x1b[31 \x1b]0;title\x07ok", "ok"),
        ("\x1b/def", "/def"),
        ("\x1b]0;line1\nline2\x07ok", "ok"),
        ("\x1b]0;line1\nline2\x1b\\ok", "ok"),
        ("\x1bPline1\nline2\x1b\\ok", "ok"),
        ("\x1bXline1\nline2\x9cok", "ok"),
        ("\x1b^line1\nline2\x1b\\ok", "ok"),
        ("\x1b_line1\nline2\x1b\\ok", "ok"),
        ("\x9d0;osc-c1\nline2\x07ok", "ok"),
        ("\x90dcs-c1\nline2\x9cok", "ok"),
        ("\x98sos-c1\nline2\x1b\\ok", "ok"),
        ("\x9epm-c1\nline2\x9cok", "ok"),
        ("\x9fapc-c1\nline2\x1b\\ok", "ok"),
        ("\x1b\x1b[31mok", "ok"),
        ("plain\x1b", "plain"),
    ],
)
def test_strip_ansi_cases(raw: str, expected: str) -> None:
    assert sl._strip_ansi(raw) == expected


# ── URL redaction & sanitization ─────────────────────────────────────────────


def test_url_redaction_authority_edge_cases() -> None:
    user = "alice"
    pw = "fake-pass"
    cases = [
        (_basic_url("https", _cred_pair(user, pw), "example.test", "/repo"), "https://<redacted>@example.test/repo"),
        (
            _basic_url("https", _cred_pair(user, "p/w"), "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "/"), "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "08080/"), "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "1.2.3/"), "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "99999/"), "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p@1/2"), "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", user + "," + pw, "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", user + ";" + pw, "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p,q"), "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p;q"), "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, pw), "[::1]:8080", "/@alice/repo"),
            "https://<redacted>@[::1]:8080/@alice/repo",
        ),
        (
            _basic_url("https", "/" * 200, "example.test", "/repo"),
            "https://<redacted>@example.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p@" + "s/w"), "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p@" + "s.com/w"), "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p@" + "s/" + pw), "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p@" + "s.com/" + pw), "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p/q@s/w1@t.test/" + pw), "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p@s,w"), "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", _cred_pair(user, "p@s;w"), "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", user + "/" + pw, "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", user + "/a/b/" + pw, "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", user + "/" + pw, "evil.test"),
            "https://<redacted>@evil.test",
        ),
        (
            _basic_url("https", user + "/" + pw, "evil.test", "/repo?email=bob@other.test&token=" + pw),
            "https://<redacted>@evil.test/repo?email=bob@other.test&token=<redacted>",
        ),
        (
            _basic_url("https", user + ",pass/" + pw, "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
        (
            _basic_url("https", _cred_pair("alice.smith", pw + "/"), "evil.test", "/repo"),
            "https://<redacted>@evil.test/repo",
        ),
    ]
    for raw, expected in cases:
        got = sl._sanitize_text(raw)
        assert got == expected, f"{raw!r} -> {got!r}"
        assert pw not in got
        assert sl._sanitize_text(got) == got


def test_url_redaction_preserves_at_in_path_and_clean_query_fragment() -> None:
    ipv6_url = "http://[::1]:8080/@" + "alice/repo"
    intranet_url = "http://intranet:8080/@" + "alice/repo"
    ipv6_bare = "http://[::1]/@" + "alice/repo"
    bare_mention = "@" + "alice/repo"
    clean_frag = "https://example.test/page#section-2"
    clean_query = "https://example.test/page?page=2&sort=asc"
    for item in (ipv6_url, intranet_url, ipv6_bare, bare_mention, clean_frag, "#section-2", clean_query):
        assert sl._sanitize_text(item) == item


def test_url_redaction_query_and_nested_urls() -> None:
    tok = "tok-val"
    u2 = "bob"
    p2 = "pw-val"
    nested = _basic_url("https", _cred_pair(u2, p2), "b.test", "/?token=" + tok)

    assert sl._sanitize_text(_query_url("https://example.test/", "access_token", tok)) == (
        "https://example.test/?access_token=<redacted>"
    )
    assert sl._sanitize_text(_query_url("https://example.test/", "token", tok, "&ok=1")) == (
        "https://example.test/?token=<redacted>&ok=1"
    )
    assert sl._sanitize_text(_query_url("https://example.test/", "access%5Ftoken", tok)) == (
        "https://example.test/?access%5Ftoken=<redacted>"
    )
    assert sl._sanitize_text(_query_url("https://example.test/", "access%255ftoken", tok)) == (
        "https://example.test/?access%255ftoken=<redacted>"
    )
    assert sl._sanitize_text(_query_url("https://example.test/", "token", tok, ";ok=1")) == (
        "https://example.test/?token=<redacted>;ok=1"
    )
    assert sl._sanitize_text(_query_url("https://example.test/", "next", nested, "&ok=1")) == (
        "https://example.test/?next=https://<redacted>@b.test/?token=<redacted>&ok=1"
    )
    assert sl._sanitize_text("https://example.test/?next=https://b.test/p&token=" + tok) == (
        "https://example.test/?next=https://b.test/p&token=<redacted>"
    )
    assert (
        sl._sanitize_text(
            "https://example.test/?a=1&" + _basic_url("https", _cred_pair(u2, p2), "b.test", "/x") + "&token=" + tok
        )
        == "https://example.test/?a=1&https://<redacted>@b.test/x&token=<redacted>"
    )
    assert sl._sanitize_text("https://a.test," + _basic_url("https", _cred_pair(u2, p2), "b.test", "/x")) == (
        "https://a.test,https://<redacted>@b.test/x"
    )
    assert sl._sanitize_text("https://a.test;" + _basic_url("https", _cred_pair(u2, p2), "b.test", "/x")) == (
        "https://a.test;https://<redacted>@b.test/x"
    )
    assert (
        sl._sanitize_text(
            _query_url(
                "https://example.test/", "token", tok, "," + _basic_url("https", _cred_pair(u2, p2), "b.test", "/x")
            )
        )
        == "https://example.test/?token=<redacted>,https://<redacted>@b.test/x"
    )
    assert sl._sanitize_text("https://a.test/go_" + _basic_url("https", _cred_pair(u2, p2), "b.test", "/x")) == (
        "https://a.test/go_https://<redacted>@b.test/x"
    )
    enc_nested = "https%3A%2F%2F" + u2 + "%3A" + p2 + "%40b.test%2F%3Ftoken%3D" + tok
    enc_out = sl._sanitize_text(_query_url("https://example.test/", "next", enc_nested, "&keep=1"))
    assert u2 not in enc_out and p2 not in enc_out and tok not in enc_out
    assert "keep=1" in enc_out
    enc_slash_pw = "https%3A%2F%2F" + u2 + "%3Ap%40s.com%2F" + p2 + "%40b.test%2Frepo"
    enc_slash_out = sl._sanitize_text(_query_url("https://example.test/", "next", enc_slash_pw))
    assert p2 not in enc_slash_out and "s.com" not in enc_slash_out
    assert sl._sanitize_text("https://example.test/#access_token=" + tok + "&ok=1") == (
        "https://example.test/#access_token=<redacted>&ok=1"
    )
    assert sl._sanitize_text("https://example.test/#section-1") == "https://example.test/#section-1"
    # Bare fragment redaction independent of "://" presence
    assert sl._sanitize_text("#id_token=" + tok) == "#id_token=<redacted>"
    assert sl._sanitize_text("see #id_token=" + tok + "&state=ok") == "see #id_token=<redacted>&state=ok"
    assert sl._sanitize_text("#access%5Ftoken=" + tok + ";ok=1") == "#access%5Ftoken=<redacted>;ok=1"
    assert sl._sanitize_text("#id_token=" + tok + "&next=https://a.test/") == (
        "#id_token=<redacted>&next=https://a.test/"
    )
    assert sl._sanitize_text(
        "https://a.test/#token=" + tok + "," + _basic_url("https", _cred_pair(u2, p2), "b.test", "/x")
    ) == ("https://a.test/#token=<redacted>,https://<redacted>@b.test/x")


def test_authorization_header_redaction() -> None:
    single = "single" + "_secret"
    short = "a" + "bc"
    bearer_tok = "bearer" + "_secret_123456"
    custom_tok = "csecret" + "123"
    digest_tok = "dsecret" + "123"
    proxy_tok = "psecret" + "123"
    cases = [
        ("Authorization: " + single, "Authorization: <redacted>", (single,)),
        ("Authorization: " + short, "Authorization: <redacted>", (short,)),
        ("Authorization: Bearer " + bearer_tok, "Authorization: Bearer <redacted>", (bearer_tok,)),
        ("Authorization: CustomScheme " + custom_tok, "Authorization: <redacted>", ("CustomScheme", custom_tok)),
        ("Authorization:" + single, "Authorization:<redacted>", (single,)),
        (
            'Authorization: Digest username="alice", response="' + digest_tok + '"',
            "Authorization: Digest <redacted>",
            (digest_tok,),
        ),
        (
            '{"Authorization": "Bearer ' + bearer_tok + '"}',
            '{"Authorization": "Bearer <redacted>"}',
            (bearer_tok,),
        ),
        (
            '{"Authorization": "' + single + '"}',
            '{"Authorization": "<redacted>"}',
            (single,),
        ),
        ("Proxy-Authorization: Bearer " + proxy_tok, "Proxy-Authorization: Bearer <redacted>", (proxy_tok,)),
        ("Proxy-Authorization: " + proxy_tok, "Proxy-Authorization: <redacted>", (proxy_tok,)),
        ("Authorization: <redacted>" + single, "Authorization: <redacted>", (single,)),
    ]
    for raw, expected, forbidden in cases:
        got = sl._sanitize_text(raw)
        assert got == expected, f"{raw!r} -> {got!r}"
        for secret in forbidden:
            assert secret not in got
        assert sl._sanitize_text(got) == got
    multiline = sl._sanitize_text("Authorization: " + single + "\nNext: ok")
    assert multiline == "Authorization: <redacted> Next: ok"
    assert single not in multiline
    assert sl._sanitize_text(multiline) == "Authorization: <redacted>"
    assert sl._sanitize_text("Unauthorized: ok") == "Unauthorized: ok"


def test_cap_at_url_boundary_and_control_neutralization() -> None:
    cred_tail = "https://" + _cred_pair("alice", "pw-val") + "@" + "a" * 65_530
    cut = sl._sanitize_text("prefix " + cred_tail)
    assert cut == "prefix "
    assert "pw-val" not in cut

    split_scheme = "prefix " + "a" * 65_522 + "https:/" + "/" + _cred_pair("alice", "pw-val") + "@example.test"
    assert sl._sanitize_text(split_scheme) == "prefix "

    for tail_len in range(8):
        base = "prefix https://a.test " + "x" * (65_536 - 23 - tail_len) + " "
        full = base + _basic_url("https", _cred_pair("alice", "pw-val"), "example.test", "/p")
        assert sl._cap_at_url_boundary(full, 65_536) == base

    no_url = "a" * 66_000
    assert len(sl._sanitize_text(no_url)) == 65_536

    forged = "ok\r\nFAKE\u202e\x00\u2028\u2029\x85end"
    clean = sl._sanitize_text(forged)
    _assert_no_ctrl_or_bidi(clean)
    assert "\n" not in clean and "\r" not in clean and "\u202e" not in clean


def test_sanitizer_and_scrape_errors_linear_benchmarks() -> None:
    cases = [
        "a" * 50_000,
        "a" * 66_000,
        "\x1b " * 25_000,
        "https://" + "/" * 30_000 + "@" + "a" * 10_000,
        "-----BEGIN " * 5_950,
        "\x1b[" + "0" * 50_000,
        "Authorization:" + " " * 50_000 + "\n",
    ]
    for payload in cases:
        t0 = time.perf_counter()
        _ = sl._sanitize_text(payload)
        assert time.perf_counter() - t0 < 0.1
        t1 = time.perf_counter()
        _ = sl.scrape_errors(payload)
        assert time.perf_counter() - t1 < 0.1

    redacted_slash = sl._sanitize_text(cases[3])
    assert redacted_slash == "https://<redacted>@" + "a" * 10_000


# ── HOME & input validation ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        None,
        "   ",
        " /abs/path",
        "/abs/path ",
        "relative/path",
        "~",
        "~/sub",
        "~other",
        "/abs/../escape",
        "/abs\x00/path",
        "/abs\n/path",
        "/abs\u202e/path",
        "/abs\ud800/path",
        "/abs\u2028/path",
        "/abs\u2029/path",
    ],
)
def test_validated_home_rejects_present_invalid(bad_home: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: Path("/should/not/use"))
    with pytest.raises(ValueError):
        sl._validated_home({"HOME": bad_home})


def test_validated_home_falls_back_only_when_unset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert sl._validated_home({}) == str(tmp_path)


def test_exact_str_type_rejects_subclasses(monkeypatch: pytest.MonkeyPatch) -> None:
    class StrSub(str):
        pass

    monkeypatch.setattr(Path, "home", lambda: Path("/should/not/use"))
    assert sl._is_str(StrSub("x")) is False
    with pytest.raises(ValueError):
        sl._validated_home({"HOME": StrSub("/abs/path")})
    with pytest.raises(ValueError):
        sl._validate_log_filename(StrSub("good.log"))
    with pytest.raises(ValueError):
        sl._validate_abs_or_home_path(StrSub("/abs/good.log"))
    with pytest.raises(ValueError):
        sl._resolve_log_path(StrSub("good.log"))
    with pytest.raises(ValueError):
        sl._open_dir_walk(StrSub("/abs"))
    assert sl.scrape_errors(StrSub("Error boom")) == []


def test_log_rejects_invalid_level_msg_and_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    for bad_level in (True, False, 3.0, "INFO", 99, -1):
        bad_lvl_any: Any = bad_level
        sl.log("good.log", bad_lvl_any, "hello", also_print=True)
    bad_msg_any: Any = 12345
    sl.log("good.log", sl.INFO, bad_msg_any, also_print=True)
    for bad_name in (
        "",
        "..",
        ".",
        "../escape.log",
        "sub/dir.log",
        "sub\\dir.log",
        "-leading.log",
        "ctrl\nname.log",
        "bidi\u202ename.log",
        "a..b.log",
        "~",
        "~other/x.log",
    ):
        sl.log(bad_name, sl.INFO, "hello", also_print=True)

    assert capsys.readouterr().out == ""
    log_dir = tmp_path / ".config" / "stayturgid" / "logs"
    assert not log_dir.exists()


def test_log_appends_sanitized_with_0600_and_0700(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    pw = "pw-val"
    msg = "line1\n" + _basic_url("https", _cred_pair("alice", pw), "example.test", "/repo") + "\x1b[31m\u202e"
    sl.log("fleet-health.log", sl.INFO, msg, also_print=True)

    out = capsys.readouterr().out
    assert pw not in out
    assert out.endswith("\n") and len(out.splitlines()) == 1
    _assert_no_ctrl_or_bidi(out[:-1])
    assert "https://<redacted>@example.test/repo" in out

    log_dir = tmp_path / ".config" / "stayturgid" / "logs"
    log_file = log_dir / "fleet-health.log"
    assert stat.S_IMODE(log_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600
    content = log_file.read_text(encoding="utf-8")
    assert content.endswith("\n")
    assert len(content.splitlines()) == 1
    assert pw not in content


# ── dirfd / symlink / macOS / hardlink / FIFO / lock / rotation ──────────────


def test_log_refuses_symlinks_hardlinks_and_fifos(tmp_path: Path) -> None:
    target = tmp_path / "real.log"
    target.write_text("orig\n", encoding="utf-8")

    # Symlink log file
    sym = tmp_path / "sym.log"
    sym.symlink_to(target)
    sl.log(str(sym), sl.INFO, "should-not-write")
    assert target.read_text(encoding="utf-8") == "orig\n"

    # Symlink parent dir
    sym_dir = tmp_path / "symdir"
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    sym_dir.symlink_to(real_dir)
    sl.log(str(sym_dir / "app.log"), sl.INFO, "should-not-write")
    assert not (real_dir / "app.log").exists()

    # Hardlink log file
    hard = tmp_path / "hard.log"
    os.link(target, hard)
    sl.log(str(hard), sl.INFO, "should-not-write")
    assert target.read_text(encoding="utf-8") == "orig\n"

    # Symlink lock file
    locked_log = tmp_path / "locked.log"
    locked_log.write_text("keep\n", encoding="utf-8")
    (tmp_path / "locked.log.lock").symlink_to(target)
    sl.log(str(locked_log), sl.INFO, "blocked-by-symlink-lock")
    assert locked_log.read_text(encoding="utf-8") == "keep\n"

    # FIFO log file (must not hang due to O_NONBLOCK)
    fifo = tmp_path / "pipe.log"
    os.mkfifo(fifo)
    sl.log(str(fifo), sl.INFO, "blocked-by-fifo")
    assert fifo.exists()

    # Raw ".." before normpath
    sl.log(str(real_dir) + "/../real.log", sl.INFO, "blocked-dotdot")
    assert target.read_text(encoding="utf-8") == "orig\n"


def test_macos_root_symlink_validation_and_fd_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")

    def _run_case(
        root_name: str,
        *,
        link_uid: int = 0,
        link_target: str | None = None,
        priv_mode: int = stat.S_IFDIR | 0o755,
        priv_uid: int = 0,
        tgt_mode: int = stat.S_IFDIR | 0o755,
        tgt_uid: int = 0,
        raise_on_tgt_fstat: BaseException | None = None,
    ) -> list[int]:
        opened: list[int] = []
        closed: list[int] = []
        fd_roles: dict[int, str] = {}
        next_fd = 100

        def fake_open(path: str, flags: int, mode: int = 0o777, dir_fd: int | None = None) -> int:
            nonlocal next_fd
            fd = next_fd
            next_fd += 1
            role = path if dir_fd is None else f"{fd_roles[dir_fd]}:{path}"
            fd_roles[fd] = role
            opened.append(fd)
            return fd

        def fake_close(fd: int) -> None:
            closed.append(fd)

        def fake_lstat(path: str, dir_fd: int | None = None) -> Any:
            return os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, link_uid, 0, 10, 0, 0, 0))

        def fake_readlink(path: str, dir_fd: int | None = None) -> str:
            return link_target if link_target is not None else f"private/{path}"

        def fake_fstat(fd: int) -> Any:
            role = fd_roles[fd]
            if role == "/:private":
                return os.stat_result((priv_mode, 2, 1, 2, priv_uid, 0, 0, 0, 0, 0))
            if role == f"/:private:{root_name}":
                if raise_on_tgt_fstat is not None:
                    raise raise_on_tgt_fstat
                return os.stat_result((tgt_mode, 3, 1, 2, tgt_uid, 0, 0, 0, 0, 0))
            return os.stat_result((stat.S_IFDIR | 0o755, 4, 1, 2, 0, 0, 0, 0, 0, 0))

        monkeypatch.setattr(os, "open", fake_open)
        monkeypatch.setattr(os, "close", fake_close)
        monkeypatch.setattr(os, "lstat", fake_lstat)
        monkeypatch.setattr(os, "readlink", fake_readlink)
        monkeypatch.setattr(os, "fstat", fake_fstat)

        path = "/" + root_name + "/sub"
        fd = sl._open_dir_walk(path, create=False)
        sl._close_fd_quiet(fd)
        assert sorted(opened) == sorted(closed)
        return opened

    for name in ("var", "etc", "t" + "mp"):
        _run_case(name)
        _run_case(name, link_target="/private/" + name)

    with pytest.raises(OSError):
        _run_case("var", link_uid=501)
    with pytest.raises(OSError):
        _run_case("var", link_target="../other")
    with pytest.raises(OSError):
        _run_case("var", priv_uid=501)
    with pytest.raises(OSError):
        _run_case("var", priv_mode=stat.S_IFREG | 0o644)
    with pytest.raises(OSError):
        _run_case("var", tgt_uid=501)
    with pytest.raises(OSError):
        _run_case("var", tgt_mode=stat.S_IFREG | 0o644)

    # Ensure KeyboardInterrupt closes every opened descriptor.
    leaked_check: dict[str, set[int]] = {"opened": set(), "closed": set()}
    counter = [200]

    def ki_open(path: str, flags: int, mode: int = 0o777, dir_fd: int | None = None) -> int:
        fd = counter[0]
        counter[0] += 1
        leaked_check["opened"].add(fd)
        return fd

    def ki_close(fd: int) -> None:
        leaked_check["closed"].add(fd)

    def ki_lstat(path: str, dir_fd: int | None = None) -> Any:
        return os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, 0, 0, 10, 0, 0, 0))

    def ki_readlink(path: str, dir_fd: int | None = None) -> str:
        return "private/" + path

    def ki_fstat(fd: int) -> Any:
        if fd == 202:
            raise KeyboardInterrupt("stop")
        return os.stat_result((stat.S_IFDIR | 0o755, 2, 1, 2, 0, 0, 0, 0, 0, 0))

    monkeypatch.setattr(os, "open", ki_open)
    monkeypatch.setattr(os, "close", ki_close)
    monkeypatch.setattr(os, "lstat", ki_lstat)
    monkeypatch.setattr(os, "readlink", ki_readlink)
    monkeypatch.setattr(os, "fstat", ki_fstat)

    with pytest.raises(KeyboardInterrupt):
        sl._open_dir_walk("/var/folders/x", create=False)
    assert leaked_check["opened"] == leaked_check["closed"]


def test_trim_rotation_atomic_and_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_file = tmp_path / "rotate.log"
    old_ts = (datetime.datetime.now() - datetime.timedelta(days=45)).strftime("%Y-%m-%d %H:%M:%S")
    now_ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_file.write_text(
        f"{old_ts}  INFO old line\n{now_ts}  INFO keep 1\n{now_ts}  INFO keep 2\n{now_ts}  INFO keep 3\n",
        encoding="utf-8",
    )
    os.chmod(log_file, 0o644)

    # Numeric/bool/overflow validation
    bad_bool: Any = True
    assert sl.trim_old_lines(str(log_file), max_age_days=10**400) == 0
    assert sl.trim_old_lines(str(log_file), max_age_days=bad_bool) == 0
    assert sl.trim_old_lines(str(log_file), max_age_days=-1) == 0
    assert sl.trim_old_lines(str(log_file), keep=bad_bool) == 0
    assert sl.trim_to_lines(str(log_file), max_lines=bad_bool) == 0
    assert sl.trim_to_lines(str(log_file), max_lines=-5) == 0
    assert sl.trim_to_lines(str(log_file), max_lines=10**400) == 0
    assert sl.trim_log(str(log_file), max_age_days=bad_bool, max_lines=2) == (0, 0)

    age_removed, line_removed = sl.trim_log(str(log_file), max_age_days=30, max_lines=2)
    assert age_removed == 1
    assert line_removed == 1
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600
    kept = log_file.read_text(encoding="utf-8").splitlines()
    assert len(kept) == 2
    assert "keep 2" in kept[0] and "keep 3" in kept[1]

    # max_lines=0 truncates cleanly (bug fix for lines[-0:])
    assert sl.trim_to_lines(str(log_file), 0) == 2
    assert log_file.read_text(encoding="utf-8") == ""

    # Bounded read refuses oversized log files without modifying them
    log_file.write_text("small\n", encoding="utf-8")
    monkeypatch.setattr(sl, "_MAX_ROTATE_BYTES", 3)
    assert sl.trim_to_lines(str(log_file), 0) == 0
    assert log_file.read_text(encoding="utf-8") == "small\n"


def test_write_all_handles_short_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    buf = bytearray()

    def short_write(_fd: int, data: memoryview) -> int:
        chunk = bytes(data[:2])
        buf.extend(chunk)
        return len(chunk)

    monkeypatch.setattr(os, "write", short_write)
    sl._write_all(1, b"abcdefg")
    assert bytes(buf) == b"abcdefg"


# ── scrape_errors() & bounded JSONL pre-parse ────────────────────────────────


def test_scrape_errors_jsonl_sanitization_and_dos_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    real_loads = json.loads
    loads_called = 0

    def counting_loads(*args: Any, **kwargs: Any) -> Any:
        nonlocal loads_called
        loads_called += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(json, "loads", counting_loads)

    # Reject array/item/depth/digit-run bombs BEFORE json.loads()
    assert sl.scrape_errors("[]," * 100_005) == []
    assert sl.scrape_errors('{"a":[' + "[]," * 100_005 + "]}") == []
    assert sl.scrape_errors('{"a":[' + "[]," * 600 + "]}") == []
    assert sl.scrape_errors('{"a":' * 40 + "1" + "}" * 40) == []
    assert sl._is_safe_json_object('{"level":"err","n":' + "9" * 4301 + "}") is False
    assert sl.scrape_errors('{"level":"err","n":' + "9" * 4301 + "}") == []
    assert loads_called == 0
    assert sl._is_safe_json_object('{"level":"err","n":' + "9" * 4300 + "}") is True
    assert sl._is_safe_json_object('{"level":"err","s":"' + "9" * 5000 + '"}') is True

    # Reject duplicate keys (including escaped), NaN/Infinity, overflow float, and lone surrogates
    for bad_json in (
        '{"level":"err","message":"a","message":"b"}',
        '{"level":"err","message":"Error a","message":"Error b"}',
        '{"level":"err","mess\\u0061ge":"a","message":"b"}',
        '{"level":"err","x":NaN,"message":"Error m"}',
        '{"level":"err","x":Infinity,"message":"Error m"}',
        '{"level":"err","x":-Infinity,"message":"Error m"}',
        '{"level":"err","x":1e309,"message":"Error m"}',
        '{"level":"err","meta":[1,{"k":-1e309}],"message":"Error m"}',
        '{"level":"err","message":"Error \\ud800"}',
        '{"level":"err","\\ud800":1,"message":"Error m"}',
    ):
        assert sl.scrape_errors(bad_json) == [], bad_json

    # Valid JSONL with forged tag/msg/ANSI/URL credentials
    pw = "pw-val"
    payload = json.dumps(
        {
            "timestamp": "2026-12-20 12:00:00",
            "level": "err",
            "tag": "repair\nFAKE\u202e\x1b[31m",
            "message": "boom\r\n" + _basic_url("https", _cred_pair("alice", pw), "example.test", "/repo"),
        }
    )
    rows = sl.scrape_errors(payload)
    assert len(rows) == 1
    assert rows[0][0] == sl.ERR
    assert pw not in rows[0][1]
    assert "https://<redacted>@example.test/repo" in rows[0][1]
    _assert_no_ctrl_or_bidi(rows[0][1])

    # Non-string level/fields handled safely
    assert sl.scrape_errors(json.dumps({"level": {"nested": 1}, "message": "ok"})) == []
    # Multiline OSC hides spoofed FATAL line
    res = sl.scrape_errors("ok\n\x1b]0;title\nFATAL\x07after\nError real")
    assert res == [(sl.ERR, "Error real")]
