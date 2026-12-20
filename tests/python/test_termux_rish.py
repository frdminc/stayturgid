"""Unit tests for stayturgid_rish install helpers."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "device" / "termux" / "py"))

import stayturgid_rish as rish


def test_wrapper_body_sets_termux_app_id():
    body = rish._WRAPPER_BODY.format(rish_dir="/tmp/rish", dex="rish_shizuku.dex", pkg="moe.shizuku.privileged.api")
    assert 'RISH_APPLICATION_ID="com.termux"' in body
    assert "ShizukuShellLoader" in body


def test_install_rewrites_a_stale_wrapper_when_the_dex_is_current(tmp_path, monkeypatch):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"dexdata")
    _point_at(tmp_path, monkeypatch, apk)
    path = Path(rish.install(force=True))
    assert rish.install_changed() == (str(path), False)  # nothing differs: unchanged
    path.write_text("#!/system/bin/sh\nexec /system/bin/app_process old\n")  # pre-fix wrapper
    _, changed = rish.install_changed()
    assert changed is True
    assert "unset LD_LIBRARY_PATH" in path.read_text()


def test_wrapper_body_drops_termux_library_path():
    """Termux's LD_LIBRARY_PATH makes the system app_process bind Termux's liblzma
    (no Xzs_Construct) and die at link time; the wrapper must clear it before exec."""
    body = rish._WRAPPER_BODY.format(rish_dir="/tmp/rish", dex="rish_shizuku.dex", pkg="moe.shizuku.privileged.api")
    assert "unset LD_LIBRARY_PATH" in body
    assert body.index("unset LD_LIBRARY_PATH") < body.index("exec /system/bin/app_process")


def test_install_writes_dex_and_wrapper(tmp_path, monkeypatch):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"dexdata")
    monkeypatch.setattr(rish, "HOME", str(tmp_path / "home"))
    monkeypatch.setattr(rish, "STG", str(tmp_path / "home" / ".stayturgid"))
    monkeypatch.setattr(rish, "BIN", str(tmp_path / "home" / ".stayturgid" / "bin"))
    monkeypatch.setattr(rish, "RISH_DIR", str(tmp_path / "home" / ".stayturgid" / "lib" / "rish"))
    monkeypatch.setattr(rish, "WRAPPER", str(tmp_path / "home" / ".stayturgid" / "bin" / "rish"))
    monkeypatch.setattr(rish, "shizuku_apk_path", lambda: str(apk))
    path = rish.install(force=True)
    assert Path(path).is_file()
    assert Path(rish.RISH_DIR, "rish_shizuku.dex").read_bytes() == b"dexdata"
    assert Path(path).stat().st_mode & 0o111
    assert rish.installed()


def _point_at(tmp_path, monkeypatch, apk):
    monkeypatch.setattr(rish, "HOME", str(tmp_path / "home"))
    monkeypatch.setattr(rish, "STG", str(tmp_path / "home" / ".stayturgid"))
    monkeypatch.setattr(rish, "BIN", str(tmp_path / "home" / ".stayturgid" / "bin"))
    monkeypatch.setattr(rish, "RISH_DIR", str(tmp_path / "home" / ".stayturgid" / "lib" / "rish"))
    monkeypatch.setattr(rish, "WRAPPER", str(tmp_path / "home" / ".stayturgid" / "bin" / "rish"))
    monkeypatch.setattr(rish, "shizuku_apk_path", lambda: str(apk))


def test_install_replaces_a_stale_dex_after_an_app_update(tmp_path, monkeypatch):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"old")
    _point_at(tmp_path, monkeypatch, apk)
    rish.install(force=True)
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"new")
    rish.install()
    assert Path(rish.RISH_DIR, "rish_shizuku.dex").read_bytes() == b"new"


def test_install_leaves_a_current_dex_alone(tmp_path, monkeypatch):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"same")
    _point_at(tmp_path, monkeypatch, apk)
    rish.install(force=True)
    dex = Path(rish.RISH_DIR, "rish_shizuku.dex")
    before = dex.stat().st_mtime_ns
    rish.install()
    assert dex.stat().st_mtime_ns == before


def test_install_command_reports_a_change_only_when_it_writes(tmp_path, monkeypatch, capsys):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"same")
    _point_at(tmp_path, monkeypatch, apk)
    assert rish.main(["install"]) == 0
    assert capsys.readouterr().out.startswith("rish installed: ")
    assert rish.main(["install"]) == 0
    assert capsys.readouterr().out.startswith("rish up to date: ")
    # The role's changed_when keys on the first form only (rish.yml).
    role = REPO / "ansible_collections/stayturgid/termux/roles/termux_userland"
    task = yaml.safe_load((role / "tasks/rish.yml").read_text())[0]
    assert task["changed_when"] == "'rish installed:' in (_rish_install.stdout | default(''))"


def test_strip_ansi_handles_ecma48_edge_cases():
    assert rish._strip_ansi("\x1b7") == ""
    assert rish._strip_ansi("\x1b !b") == ""
    assert rish._strip_ansi("\x1b[123") == ""
    assert rish._strip_ansi("\x9b123") == ""
    assert rish._strip_ansi("\x1b[31 \x1b]0;title\x07ok") == "ok"
    assert rish._strip_ansi("\x1b/def") == "/def"
    assert rish._strip_ansi("\x1b[38;5;196mhello\x1b[0m") == "hello"
    # Multiline OSC, DCS, SOS, PM, APC (7-bit ESC and 8-bit C1 forms).
    assert rish._strip_ansi("\x1b]0;line1\nline2\x07ok") == "ok"
    assert rish._strip_ansi("\x9d0;line1\nline2\x9cok") == "ok"
    assert rish._strip_ansi("\x1bP1;2\nline2\x1b\\ok") == "ok"
    assert rish._strip_ansi("\x901;2\nline2\x9cok") == "ok"
    assert rish._strip_ansi("\x1bXsos\nline2\x1b\\ok") == "ok"
    assert rish._strip_ansi("\x98sos\nline2\x9cok") == "ok"
    assert rish._strip_ansi("\x1b^pm\nline2\x1b\\ok") == "ok"
    assert rish._strip_ansi("\x9epm\nline2\x9cok") == "ok"
    assert rish._strip_ansi("\x1b_apc\nline2\x1b\\ok") == "ok"
    assert rish._strip_ansi("\x9fapc\nline2\x9cok") == "ok"


def test_sanitize_urls_redacts_userinfo_authority_and_query():
    user = "demo_user"
    cred = "demo_val"
    cred2 = "demo_val2"
    tok = "tok_val"
    host = "example.test"
    host2 = "other.example"
    # Basic auth + port + query using RFC 2606 domain and dynamic assembly.
    u1 = "https://" + user + ":" + cred + "@" + host + ":8443/api?token=" + tok + "&ok=1"
    assert rish._sanitize_error_text(u1) == "https://[redacted]@example.test:8443/api?token=[redacted]&ok=1"

    # '@' inside userinfo uses last '@' as host delimiter.
    u_at = "https://" + user + "@org:" + cred + "@" + "example.com/p"
    assert rish._sanitize_error_text(u_at) == "https://[redacted]@example.com/p"

    # IPv6 literal with and without zone id.
    u_v6 = "https://" + user + ":" + cred + "@" + "[::1]:8443/x"
    assert rish._sanitize_error_text(u_v6) == "https://[redacted]@[::1]:8443/x"
    u_v6z = "https://" + user + ":" + cred + "@" + "[fe80::1%25eth0]:8080/x"
    assert rish._sanitize_error_text(u_v6z) == "https://[redacted]@[fe80::1%25eth0]:8080/x"

    # Adjacent credentialed URLs separated by ',' or ';'.
    for sep in (",", ";"):
        pair = "https://" + user + ":" + cred + "@" + host + sep + "https://" + user + ":" + cred2 + "@" + host2
        out_pair = rish._sanitize_error_text(pair)
        assert cred not in out_pair
        assert cred2 not in out_pair
        assert out_pair == "https://[redacted]@" + host + sep + "https://[redacted]@" + host2

    # Semicolon-separated query param and nested URL inside a URL still get redacted.
    q_semi = "https://" + host + "/cb?a=1;token=" + tok + ";ok=1"
    assert rish._sanitize_error_text(q_semi) == "https://example.test/cb?a=1;token=[redacted];ok=1"
    q_semi_nested = "https://" + host + "/?x=1;https://" + user + ":" + cred + "@" + host2 + "/p?k=1&token=" + cred2
    q_semi_out = rish._sanitize_error_text(q_semi_nested)
    assert cred not in q_semi_out
    assert cred2 not in q_semi_out
    assert q_semi_out == "https://example.test/?x=1;https://[redacted]@other.example/p?k=1&token=[redacted]"

    # Malformed authorities, leading-zero/zero/oversized ports, '@'+'/' passwords, and slash-only passwords.
    for bad_auth in (
        user + ":" + cred + "@" + host + ":99999/p",
        user + ":" + cred + "@" + host + ":notport/p",
        user + ":" + cred + "@" + "[not-ipv6]:8080/p",
        user + ":" + cred + "@" + "[::1/p",
        user + "%3A" + cred + "%40" + host + "/p",
        user + "%3A" + cred + "/p",
        user + ":08080/@" + host + "/p",
        user + ":080/@" + host + "/p",
        user + ":0/@" + host + "/p",
        user + ":" + ("9" * 5000) + "/@" + host + "/p",
        user + ":s/" + cred + "@" + host + "/p",
        user + ":s.com/" + cred + "@" + host + "/p",
        user + ":p@s/" + cred + "@" + host + "/p",
        user + ":p@s.com/" + cred + "@" + host + "/p",
        user + ":p@s.com/" + cred + "/@" + host + "/p",
        user + "/" + cred + "@" + host + "/p",
        user + "/" + cred + "%40" + host + "/p",
        user + ":" + cred + "@" + host + "/go/" + "https://" + user + ":" + cred2 + "@" + host2 + "/q",
    ):
        out = rish._sanitize_error_text("https://" + bad_auth)
        assert cred not in out, f"leaked cred for {bad_auth!r}: {out!r}"
        assert cred2 not in out, f"leaked cred2 for {bad_auth!r}: {out!r}"
        assert "[redacted]" in out

    # Dotted username with non-numeric port before '/@'.
    dotted_out = rish._sanitize_error_text("https://alice.smith:" + cred + "/@" + host + "/p")
    assert cred not in dotted_out
    assert "[redacted]" in dotted_out

    # Path '@' credential followed by a benign '@handle' segment preserves the handle.
    mixed_at = rish._sanitize_error_text("https://" + user + ":p@s/" + cred + "@" + host + "/users/@bob")
    assert cred not in mixed_at
    assert mixed_at == "https://[redacted]@" + host + "/users/@bob"

    # Percent-encoded query key, semicolon separator, fragment token, nested encoded URL.
    u_q = "https://" + host + "/cb?api%5Fkey=" + tok + ";ok=1#access_token=" + tok
    assert rish._sanitize_error_text(u_q) == "https://example.test/cb?api%5Fkey=[redacted];ok=1#access_token=[redacted]"

    nested_enc = "https%3A%2F%2F" + user + "%3A" + cred + "%40" + "example.com%2Fx%3Ftoken%3D" + tok
    u_nested = "https://a.test/redir?next=" + nested_enc + "&ok=1"
    scrubbed_nested = rish._sanitize_error_text(u_nested)
    assert cred not in scrubbed_nested
    assert tok not in scrubbed_nested
    assert "[redacted]" in scrubbed_nested
    assert "&ok=1" in scrubbed_nested

    # Backslash authority terminator cannot leak user:cred.
    u_bs = "https://" + user + ":" + cred + "\\@" + host + "/p"
    scrubbed_bs = rish._sanitize_error_text(u_bs)
    assert cred not in scrubbed_bs
    assert "[redacted]" in scrubbed_bs

    # Benign URLs, @handle paths, fragments, queries, and text stay intact.
    for benign in (
        "https://example.test:8443/v1/ok?page=2&sort=asc",
        "https://[::1]:8080/@alice/repo",
        "https://intranet:8080/@alice/repo",
        "https://example.test/users/@alice/repo",
        "@alice/repo",
        "#section-2",
        "https://example.test/doc#section-2",
        "?page=2&sort=asc",
        "package:/data/app/base.apk",
    ):
        assert rish._sanitize_error_text(benign) == benign


def test_sanitize_auth_headers_and_bare_fragments():
    single = "single" + "_secret"
    short = "ab" + "c"
    bearer = "bearer_secret_" + "123456"
    custom = "csecret" + "123"
    tok = "frag_tok_" + "987"

    cases = [
        ("Authorization: " + single, single),
        ("Authorization: " + short, short),
        ("Authorization: Bearer " + bearer, bearer),
        ("Authorization: CustomScheme " + custom, custom),
        ("Proxy-Authorization: CustomScheme " + custom, custom),
        ('Authorization: "Bearer ' + bearer + '"', bearer),
        ('Authorization: Digest username="u", response="' + custom + '"', custom),
    ]
    for raw, secret in cases:
        out = rish._sanitize_error_text(raw)
        assert secret not in out, f"leaked {secret!r} from {raw!r}: {out!r}"
        assert "[redacted]" in out

    # Newline, comma, and semicolon terminate auth header values; redaction is idempotent.
    hdr_nl = rish._sanitize_error_text("Authorization: " + single + "\nnext_line=ok")
    assert single not in hdr_nl
    assert "next_line=ok" in hdr_nl
    once = rish._sanitize_error_text("Authorization: Bearer " + bearer + " failed")
    assert rish._sanitize_error_text(once) == once

    # Bare fragments without '://' are still redacted while preserving '#section-2'.
    for frag, secret in (
        ("#id_token=" + tok, tok),
        ("prefix #access_token=" + tok + ";ok=1", tok),
        ("#api%5Fkey=" + tok, tok),
        ("#a=1#id_token=" + tok, tok),
        ("#next=https%3A%2F%2Fu%3A" + tok + "%40example.test%2Fp", tok),
        ("#https%3A%2F%2Fu%3A" + tok + "%40example.test%2Fp", tok),
    ):
        out = rish._sanitize_error_text(frag)
        assert secret not in out, f"leaked {secret!r} from {frag!r}: {out!r}"
        assert "[redacted]" in out
    assert rish._sanitize_error_text("#section-2") == "#section-2"


def test_sanitize_truncates_at_url_boundary_before_scanning():
    prefix = "a" * 65_520 + " "
    url = "https://" + "u_demo" + ":" + "p_demo" + "@" + "example.test/path"
    out = rish._sanitize_error_text(prefix + url)
    assert "p_demo" not in out
    assert out == prefix
    # Unbroken URL starting at index 0 exceeding limit must not split mid-credential.
    giant_url = "https://" + "u_secret" + ("a" * 65_600) + "@example.test/path"
    giant_out = rish._sanitize_error_text(giant_url)
    assert "u_secret" not in giant_out
    assert giant_out == "[redacted]"
    # Unbroken 66k buffer without '://' caps at 65,536 chars.
    capped = rish._sanitize_error_text("a" * 66_000)
    assert len(capped) == 65_536


def test_sanitize_linear_time_benchmarks():
    import time

    samples = [
        ("50k_a", "a" * 50_000),
        ("66k_a", "a" * 66_000),
        ("50k_esc_spaces", "\x1b" + " " * 50_000),
        ("25k_esc_space_pairs", "\x1b " * 25_000),
        ("30k_slashes_at", "https://" + "/" * 30_000 + "@" + "a" * 10_000),
        ("5950_begin", "-----BEGIN " * 5_950),
        ("auth_repeat", "Authorization: " * 4_000),
        ("auth_long", "Authorization: " + "a" * 50_000),
        ("osc_bel_repeat", "\x1b]0;a\x07" * 5_000),
        ("osc_st_repeat", "\x1b]0;a\x1b\\" * 5_000),
    ]
    for name, payload in samples:
        start = time.perf_counter()
        rish._sanitize_error_text(payload)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.1, f"{name} took {elapsed:.4f}s (must be < 0.1s)"


def test_resolve_home_and_package_validation(monkeypatch):
    import pytest

    expected = str(Path.home())
    assert rish._resolve_home({}) == expected

    class _StrSub(str):
        pass

    bad_homes = [
        "",
        None,
        "   ",
        " /valid",
        "/valid ",
        "relative/path",
        "~",
        "~/dir",
        "/a/../b",
        "/a/./b",
        "/a//b",
        "/a\\b",
        "/a\x00b",
        "/a\nb",
        "/a\tb",
        "/a\u202eb",
        "/a\u2028b",
        "/a\u2029b",
        "/a\ud800b",
        _StrSub("/valid"),
    ]
    for bad in bad_homes:
        with pytest.raises(ValueError):
            rish._resolve_home({"HOME": bad})

    assert rish._resolve_shizuku_package({}) == "moe.shizuku.privileged.api"
    assert rish._resolve_shizuku_package({"STAYTURGID_SHIZUKU_PACKAGE": "com.example.pkg_1"}) == "com.example.pkg_1"
    for bad_pkg in ("", None, "single", "1bad.pkg", "com..api", "com.api.", "com.api;id", "-pkg", "com.api\n"):
        with pytest.raises(ValueError):
            rish._resolve_shizuku_package({"STAYTURGID_SHIZUKU_PACKAGE": bad_pkg})

    monkeypatch.setattr(rish, "RISH_DIR", "/valid/dir;id")
    with pytest.raises(ValueError):
        rish._wrapper_body()
    monkeypatch.setattr(rish, "RISH_DIR", "/valid/dir/$(id)")
    with pytest.raises(ValueError):
        rish._wrapper_body()
    monkeypatch.setattr(rish, "RISH_DIR", "/valid/`id`/rish")
    with pytest.raises(ValueError):
        rish._wrapper_body()
    monkeypatch.setattr(rish, "RISH_DIR", "/valid/../rish")
    with pytest.raises(ValueError):
        rish._wrapper_body()
    monkeypatch.setattr(rish, "RISH_DIR", "/valid/rish\n")
    with pytest.raises(ValueError):
        rish._wrapper_body()
    monkeypatch.setattr(rish, "RISH_DIR", "/valid/rish")
    monkeypatch.setattr(rish, "DEX_NAME", "../bad.dex")
    with pytest.raises(ValueError):
        rish._wrapper_body()
    monkeypatch.setattr(rish, "DEX_NAME", "a;b.dex")
    with pytest.raises(ValueError):
        rish._wrapper_body()
    monkeypatch.setattr(rish, "DEX_NAME", "rish_shizuku.dex")
    monkeypatch.setattr(rish, "SHIZUKU_PKG", "moe.shizuku;id")
    with pytest.raises(ValueError):
        rish._wrapper_body()


def test_zip_apk_guards_symlink_duplicate_traversal_bomb_and_corrupt(tmp_path):
    import os
    import stat

    import pytest

    # Symlink APK path rejected.
    real_apk = tmp_path / "real.apk"
    with zipfile.ZipFile(real_apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"ok")
    link_apk = tmp_path / "link.apk"
    link_apk.symlink_to(real_apk)
    with pytest.raises(OSError):
        rish._read_dex_from_apk(str(link_apk), "rish_shizuku.dex")

    # Symlink ancestor directory rejected.
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    nested_apk = real_dir / "base.apk"
    with zipfile.ZipFile(nested_apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"ok")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        rish._read_dex_from_apk(str(link_dir / "base.apk"), "rish_shizuku.dex")

    # Symlink zip entry rejected.
    sym_zip = tmp_path / "sym_entry.apk"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        info = zipfile.ZipInfo("assets/rish_shizuku.dex")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"../other")
    with pytest.raises(RuntimeError, match="symlink"):
        rish._read_dex_from_apk(str(sym_zip), "rish_shizuku.dex")

    # Duplicate matching entries rejected (exact and dot-normalized).
    dup_zip = tmp_path / "dup.apk"
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"first")
        zf.writestr("assets/rish_shizuku.dex", b"second")
    with pytest.raises(RuntimeError, match="duplicate"):
        rish._read_dex_from_apk(str(dup_zip), "rish_shizuku.dex")

    dup_dot = tmp_path / "dup_dot.apk"
    with zipfile.ZipFile(dup_dot, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"first")
        zf.writestr("assets/./rish_shizuku.dex", b"second")
    with pytest.raises(RuntimeError, match="duplicate"):
        rish._read_dex_from_apk(str(dup_dot), "rish_shizuku.dex")

    # Non-canonical single entry rejected.
    noncanon_zip = tmp_path / "noncanon.apk"
    with zipfile.ZipFile(noncanon_zip, "w") as zf:
        zf.writestr("assets/./rish_shizuku.dex", b"ok")
    with pytest.raises(RuntimeError, match="not canonical"):
        rish._read_dex_from_apk(str(noncanon_zip), "rish_shizuku.dex")

    # Traversal entry rejected.
    trav_zip = tmp_path / "trav.apk"
    with zipfile.ZipFile(trav_zip, "w") as zf:
        zf.writestr("assets/../assets/rish_shizuku.dex", b"bad")
    with pytest.raises(RuntimeError, match="traversal"):
        rish._read_dex_from_apk(str(trav_zip), "rish_shizuku.dex")

    # High compression ratio zip bomb rejected.
    bomb_zip = tmp_path / "bomb.apk"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("assets/rish_shizuku.dex", b"A" * 300_000)
    with pytest.raises(RuntimeError, match="compression ratio"):
        rish._read_dex_from_apk(str(bomb_zip), "rish_shizuku.dex")

    # FIFO passed as APK fails immediately via O_NONBLOCK without hanging.
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.apk"
        os.mkfifo(fifo)
        with pytest.raises(OSError):
            rish._read_dex_from_apk(str(fifo), "rish_shizuku.dex")


def test_atomic_write_modes_short_write_and_cleanup(tmp_path, monkeypatch):
    import os

    import pytest

    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/rish_shizuku.dex", b"dexbytes")
    _point_at(tmp_path, monkeypatch, apk)

    # Simulate short writes (2 bytes per os.write).
    real_write = os.write

    def short_write(fd, data):
        return real_write(fd, data[:2])

    monkeypatch.setattr(os, "write", short_write)
    path, changed = rish.install_changed(force=True)
    assert changed is True
    dex = Path(rish.RISH_DIR, "rish_shizuku.dex")
    assert dex.read_bytes() == b"dexbytes"
    assert (dex.stat().st_mode & 0o777) == 0o400
    assert (Path(path).stat().st_mode & 0o777) == 0o700
    assert not any(p.name.endswith(".tmp") for p in Path(rish.RISH_DIR).iterdir())
    assert not any(p.name.endswith(".tmp") for p in Path(rish.BIN).iterdir())

    # Simulate mid-write failure: temp file is cleaned up and original dex preserved.
    def failing_write(fd, data):
        raise OSError("disk full")

    monkeypatch.setattr(os, "write", failing_write)
    with pytest.raises(OSError, match="disk full"):
        rish._atomic_write_file(rish.RISH_DIR, "rish_shizuku.dex", b"new", create_mode=0o600, final_mode=0o400)
    assert dex.read_bytes() == b"dexbytes"
    assert not any(p.name.endswith(".tmp") for p in Path(rish.RISH_DIR).iterdir())


def test_darwin_root_alias_validation(monkeypatch):
    import errno
    import os
    import stat
    from types import SimpleNamespace

    import pytest

    def make_env(
        *, link_uid=0, link_mode=stat.S_IFLNK | 0o755, target="private/var", priv_uid=0, tgt_uid=0, tgt_dir=True
    ):
        closed: list[int] = []

        def fake_open(path, flags, dir_fd=None):
            if path == "/" and dir_fd is None:
                return 10
            if path == "var" and dir_fd == 10:
                raise OSError(errno.ELOOP, "symlink")
            if path == "private" and dir_fd == 10:
                return 11
            if path == "var" and dir_fd == 11:
                return 12
            if path == "folders" and dir_fd == 12:
                return 13
            if path == "var" and dir_fd == 13:
                raise OSError(errno.ELOOP, "nested symlink")
            raise AssertionError(f"unexpected open({path!r}, dir_fd={dir_fd!r})")

        def fake_lstat(path, dir_fd=None):
            assert path == "var" and dir_fd == 10
            return SimpleNamespace(st_mode=link_mode, st_uid=link_uid)

        def fake_readlink(path, dir_fd=None):
            assert path == "var" and dir_fd == 10
            return target

        real_fstat = os.fstat
        real_close = os.close

        def fake_fstat(fd):
            if fd == 10:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            if fd == 11:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=priv_uid)
            if fd == 12:
                mode = (stat.S_IFDIR | 0o755) if tgt_dir else (stat.S_IFREG | 0o644)
                return SimpleNamespace(st_mode=mode, st_uid=tgt_uid)
            if fd == 13:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=501)
            return real_fstat(fd)

        def fake_close(fd):
            if fd in (10, 11, 12, 13):
                closed.append(fd)
                return
            real_close(fd)

        monkeypatch.setattr(os, "open", fake_open)
        monkeypatch.setattr(os, "lstat", fake_lstat)
        monkeypatch.setattr(os, "readlink", fake_readlink)
        monkeypatch.setattr(os, "fstat", fake_fstat)
        monkeypatch.setattr(os, "close", fake_close)
        return closed

    # Allowed on darwin at idx == 0 for both private/var and /private/var.
    monkeypatch.setattr(rish.sys, "platform", "darwin")
    for tgt in ("private/var", "/private/var"):
        closed = make_env(target=tgt)
        assert rish._open_dir_nofollow("/var/folders") == 13
        assert set(closed) == {10, 11, 12}

    # Rejected on linux even if /var looks like macOS alias.
    monkeypatch.setattr(rish.sys, "platform", "linux")
    closed = make_env()
    with pytest.raises(OSError):
        rish._open_dir_nofollow("/var/folders")
    assert closed == [10]

    # Rejected on darwin when idx > 0 or ownership/target/type mismatch (no leaked fds).
    monkeypatch.setattr(rish.sys, "platform", "darwin")
    for bad_kwargs, path, expected_closed in [
        ({"link_uid": 501}, "/var/folders", {10}),
        ({"target": "other/var"}, "/var/folders", {10}),
        ({"priv_uid": 501}, "/var/folders", {10, 11}),
        ({"tgt_uid": 501}, "/var/folders", {10, 11, 12}),
        ({"tgt_dir": False}, "/var/folders", {10, 11, 12}),
        ({}, "/var/folders/var", {10, 11, 12, 13}),
    ]:
        closed = make_env(**bad_kwargs)
        with pytest.raises(OSError):
            rish._open_dir_nofollow(path)
        assert set(closed) == expected_closed


def test_subprocess_guards_exact_types_and_cli_exit_codes(tmp_path, monkeypatch, capsys):
    import subprocess
    from types import SimpleNamespace

    import pytest

    for bad_timeout in (True, False, 0, -1.0, float("nan"), float("inf"), float("-inf"), 10**400, "15", None, 301.0):
        with pytest.raises(ValueError):
            rish._validate_timeout(bad_timeout)

    for bad_args in ([], "pm", ["-x"], ["pm", "--bad"], ["pm", ""], ["pm", "a\nb"], ["pm path", "x"], [123]):
        with pytest.raises(ValueError):
            rish._run(bad_args)

    captured = {}

    def fake_subproc_run(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_subproc_run)
    rish._run(["pm", "path", "moe.shizuku.privileged.api"], timeout=15)
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL
    assert captured["kwargs"]["close_fds"] is True
    assert captured["kwargs"]["encoding"] == "utf-8"
    assert captured["kwargs"]["errors"] == "replace"
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == 15.0

    # Boolean returncode False must NOT be treated as int 0.
    monkeypatch.setattr(rish, "_run", lambda args, timeout=15.0: SimpleNamespace(returncode=False, stdout="package:/x"))
    assert rish.shizuku_apk_path() is None

    # Non-bool force rejected.
    bad_force: object = 1
    with pytest.raises(ValueError):
        rish.install_changed(force=bad_force)

    # CLI rejects unexpected args and scrubs ANSI/URLs from stderr.
    assert rish.main(["install", "--bogus"]) == 2
    assert rish.main(["status", "--force"]) == 2
    assert rish.main(["which", "extra"]) == 2
    bad_cmd = "nope\x1b[31mhttps://" + "u" + ":" + "p_demo" + "@" + "example.test"
    assert rish.main([bad_cmd]) == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "p_demo" not in err
    assert "[redacted]" in err

    # CLI returns exit code 1 with scrubbed stderr when APK is invalid (zip bomb).
    bomb_apk = tmp_path / "bomb.apk"
    with zipfile.ZipFile(bomb_apk, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("assets/rish_shizuku.dex", b"Z" * 300_000)
    _point_at(tmp_path, monkeypatch, bomb_apk)
    assert rish.main(["install"]) == 1
    assert "compression ratio" in capsys.readouterr().err


def test_open_dir_nofollow_fsyncs_after_mkdir(tmp_path, monkeypatch):
    import errno
    import os

    import pytest

    synced: list[int] = []
    real_fsync = os.fsync

    def record_fsync(fd):
        synced.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", record_fsync)
    target = tmp_path / "new_a" / "new_b"
    fd = rish._open_dir_nofollow(str(target), create=True, dir_mode=0o700)
    os.close(fd)
    assert len(synced) == 2

    # Existing directories do not trigger redundant fsync.
    synced.clear()
    fd2 = rish._open_dir_nofollow(str(target), create=True, dir_mode=0o700)
    os.close(fd2)
    assert synced == []

    # Tolerated fsync errnos do not fail directory creation.
    for ignored in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):

        def ignored_fsync(fd, err=ignored):
            raise OSError(err, "unsupported")

        monkeypatch.setattr(os, "fsync", ignored_fsync)
        t_ok = tmp_path / f"ok_{ignored}"
        fd_ok = rish._open_dir_nofollow(str(t_ok), create=True, dir_mode=0o700)
        os.close(fd_ok)
        assert t_ok.is_dir()

    # Non-ignored fsync errnos propagate.
    def io_err_fsync(fd):
        raise OSError(errno.EIO, "io failure")

    monkeypatch.setattr(os, "fsync", io_err_fsync)
    with pytest.raises(OSError) as exc_info:
        rish._open_dir_nofollow(str(tmp_path / "bad_io"), create=True, dir_mode=0o700)
    assert exc_info.value.errno == errno.EIO

    # FileExistsError race skips fsync.
    called: list[int] = []

    def fail_if_called(fd):
        called.append(fd)

    real_mkdir = os.mkdir

    def racy_mkdir(path, mode=0o777, *, dir_fd=None):
        real_mkdir(path, mode, dir_fd=dir_fd)
        raise FileExistsError(errno.EEXIST, "race")

    monkeypatch.setattr(os, "fsync", fail_if_called)
    monkeypatch.setattr(os, "mkdir", racy_mkdir)
    fd_race = rish._open_dir_nofollow(str(tmp_path / "race_dir"), create=True, dir_mode=0o700)
    os.close(fd_race)
    assert called == []
