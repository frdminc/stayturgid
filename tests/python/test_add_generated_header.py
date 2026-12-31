"""Unit tests for just/tools/add_generated_header.py."""

from __future__ import annotations

import importlib.util
import io
import os
import stat
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parents[2]
_MOD = REPO / "just" / "tools" / "add_generated_header.py"
_spec = importlib.util.spec_from_file_location("add_generated_header", _MOD)
assert _spec is not None
agh = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(agh)


def _join(*parts: str) -> str:
    return "".join(parts)


# --- pure header logic ------------------------------------------------------


def test_header_line_index_no_shebang() -> None:
    assert agh.header_line_index('"use strict";\nconsole.log(1);\n') == 0


def test_header_line_index_with_shebang() -> None:
    assert agh.header_line_index("#!/usr/bin/env node\nconsole.log(1);\n") == 1


def test_header_line_index_empty_file() -> None:
    assert agh.header_line_index("") == 0


def test_has_header_true_no_shebang() -> None:
    assert agh.has_header('// @generated\n"use strict";\n') is True


def test_has_header_true_after_shebang() -> None:
    assert agh.has_header("#!/usr/bin/env node\n// @generated\nconsole.log(1);\n") is True


def test_has_header_false_missing() -> None:
    assert agh.has_header('"use strict";\nconsole.log(1);\n') is False


def test_has_header_false_shebang_file_missing_header() -> None:
    """A shebang file with no header at all — the old shell check would have
    looked at line 1 (the shebang) and never noticed either way; this must
    still correctly report "missing" rather than false-passing."""
    assert agh.has_header("#!/usr/bin/env node\nconsole.log(1);\n") is False


def test_inject_header_no_shebang() -> None:
    result = agh.inject_header('"use strict";\nconsole.log(1);\n')
    assert result == '// @generated\n"use strict";\nconsole.log(1);\n'


def test_inject_header_with_shebang() -> None:
    result = agh.inject_header("#!/usr/bin/env node\nconsole.log(1);\n")
    assert result == "#!/usr/bin/env node\n// @generated\nconsole.log(1);\n"


def test_inject_header_idempotent() -> None:
    once = agh.inject_header('"use strict";\nconsole.log(1);\n')
    twice = agh.inject_header(once)
    assert once == twice


def test_inject_header_idempotent_with_shebang() -> None:
    once = agh.inject_header("#!/usr/bin/env node\nconsole.log(1);\n")
    twice = agh.inject_header(once)
    assert once == twice


def test_inject_header_preserves_no_trailing_newline() -> None:
    result = agh.inject_header('"use strict";')
    assert result == '// @generated\n"use strict";'


def test_inject_header_empty_file() -> None:
    result = agh.inject_header("")
    assert result == "// @generated\n"


# --- find_js_files -----------------------------------------------------------


def test_find_js_files_scopes_to_known_dirs_and_excludes_node_modules(tmp_path: Path) -> None:
    (tmp_path / "just" / "tools").mkdir(parents=True)
    (tmp_path / "just" / "tools" / "a.js").write_text("a")
    (tmp_path / "just" / "tools" / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "just" / "tools" / "node_modules" / "pkg" / "b.js").write_text("b")
    (tmp_path / "docs" / "research").mkdir(parents=True)
    (tmp_path / "docs" / "research" / "c.js").write_text("c")
    (tmp_path / "control" / "bin").mkdir(parents=True)
    (tmp_path / "control" / "bin" / "unrelated.js").write_text("d")

    found = agh.find_js_files(tmp_path)
    rel = sorted(str(p.relative_to(tmp_path)) for p in found)
    assert rel == ["docs/research/c.js", "just/tools/a.js"]


# --- main() end-to-end (inject + --check) ------------------------------------


def _write_fixture_tree(root: Path) -> None:
    research = root / "docs" / "research"
    research.mkdir(parents=True)
    (research / "plain.js").write_text('"use strict";\nconsole.log(1);\n')
    tools = root / "just" / "tools"
    tools.mkdir(parents=True)
    (tools / "with_shebang.js").write_text("#!/usr/bin/env node\nconsole.log(1);\n")


def test_main_inject_mode_adds_headers(tmp_path: Path, monkeypatch) -> None:
    _write_fixture_tree(tmp_path)
    monkeypatch.setattr(agh, "__file__", str(tmp_path / "just" / "tools" / "add_generated_header.py"))

    code = agh.main([])
    assert code == 0

    plain = (tmp_path / "docs" / "research" / "plain.js").read_text()
    assert plain.startswith("// @generated\n")
    shebang_file = (tmp_path / "just" / "tools" / "with_shebang.js").read_text()
    lines = shebang_file.splitlines()
    assert lines[0] == "#!/usr/bin/env node"
    assert lines[1] == "// @generated"


def test_main_inject_mode_is_idempotent(tmp_path: Path, monkeypatch) -> None:
    _write_fixture_tree(tmp_path)
    monkeypatch.setattr(agh, "__file__", str(tmp_path / "just" / "tools" / "add_generated_header.py"))

    agh.main([])
    first_pass = (tmp_path / "docs" / "research" / "plain.js").read_text()
    agh.main([])
    second_pass = (tmp_path / "docs" / "research" / "plain.js").read_text()
    assert first_pass == second_pass


def test_main_check_mode_fails_before_inject_and_passes_after(tmp_path: Path, monkeypatch) -> None:
    _write_fixture_tree(tmp_path)
    monkeypatch.setattr(agh, "__file__", str(tmp_path / "just" / "tools" / "add_generated_header.py"))

    stderr = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stderr)
    assert agh.main(["--check"]) == 1
    assert "with_shebang.js" in stderr.getvalue() or "plain.js" in stderr.getvalue()

    agh.main([])
    assert agh.main(["--check"]) == 0


def test_main_check_mode_reports_shebang_file_correctly(tmp_path: Path, monkeypatch) -> None:
    """Regression: a file with the header correctly on line 2 (after a shebang)
    must not be reported as missing just because line 1 isn't the header."""
    root = tmp_path
    tools = root / "just" / "tools"
    tools.mkdir(parents=True)
    (tools / "with_shebang.js").write_text("#!/usr/bin/env node\n// @generated\nconsole.log(1);\n")
    monkeypatch.setattr(agh, "__file__", str(tools / "add_generated_header.py"))

    assert agh.main(["--check"]) == 0


# --- safe I/O guards ---------------------------------------------------------


def test_write_atomic_preserves_mode_and_cleans_temp(tmp_path: Path) -> None:
    exe = tmp_path / "script.js"
    exe.write_text("#!/usr/bin/env node\nconsole.log(1);\n", encoding="utf-8")
    os.chmod(exe, 0o755)

    agh.write_atomic(exe, "#!/usr/bin/env node\n// @generated\nconsole.log(1);\n")
    assert stat.S_IMODE(exe.stat().st_mode) == 0o755
    assert [p.name for p in tmp_path.iterdir()] == ["script.js"]

    plain = tmp_path / "plain.js"
    plain.write_text("console.log(2);\n", encoding="utf-8")
    os.chmod(plain, 0o644)
    agh.write_atomic(plain, "// @generated\nconsole.log(2);\n")
    assert stat.S_IMODE(plain.stat().st_mode) == 0o644

    fresh = tmp_path / "fresh.js"
    agh.write_atomic(fresh, "// @generated\n")
    assert stat.S_IMODE(fresh.stat().st_mode) == 0o600


def test_safe_io_refuses_symlinks_fifos_dirs_and_oversized(tmp_path: Path) -> None:
    real = tmp_path / "real.js"
    real.write_text("original\n", encoding="utf-8")

    # Symlink target refused on read and atomic write without altering real.js.
    link = tmp_path / "link.js"
    link.symlink_to(real)
    with pytest.raises(agh._UnsafeFileError):
        agh._read_text_safe(link)
    with pytest.raises(agh._UnsafeFileError):
        agh.write_atomic(link, "clobbered\n")
    assert real.read_text(encoding="utf-8") == "original\n"

    # Dangling symlink target refused.
    dangling = tmp_path / "dangling.js"
    dangling.symlink_to(tmp_path / "missing_target.js")
    with pytest.raises(agh._UnsafeFileError):
        agh.write_atomic(dangling, "nope\n")
    assert not (tmp_path / "missing_target.js").exists()

    # Symlink parent directory refused.
    outside = tmp_path / "outside"
    outside.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(outside)
    with pytest.raises(agh._UnsafeFileError):
        agh.write_atomic(sym_dir / "x.js", "nope\n")
    with pytest.raises(agh._UnsafeFileError):
        agh._read_text_safe(sym_dir / "x.js")
    assert list(outside.iterdir()) == []

    # Directory target refused.
    dir_js = tmp_path / "dir.js"
    dir_js.mkdir()
    with pytest.raises(agh._UnsafeFileError):
        agh._read_text_safe(dir_js)
    with pytest.raises(agh._UnsafeFileError):
        agh.write_atomic(dir_js, "nope\n")

    # FIFO refused without blocking.
    fifo = tmp_path / "pipe.js"
    os.mkfifo(fifo)
    with pytest.raises(agh._UnsafeFileError):
        agh._read_text_safe(fifo)
    with pytest.raises(agh._UnsafeFileError):
        agh.write_atomic(fifo, "nope\n")

    # Bounded read/write enforcement.
    with pytest.raises(agh._UnsafeFileError):
        agh._read_text_safe(real, max_bytes=4)
    with pytest.raises(agh._UnsafeFileError):
        agh.write_atomic(real, "0123456789", max_bytes=4)
    assert real.read_text(encoding="utf-8") == "original\n"


def test_find_js_files_refuses_symlinks_fifos_and_dir_named_js(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools = tmp_path / "just" / "tools"
    tools.mkdir(parents=True)
    outside = tmp_path / "outside.js"
    outside.write_text("x\n", encoding="utf-8")

    # Missing repo_root returns empty list cleanly.
    assert agh.find_js_files(tmp_path / "does_not_exist") == []

    # Symlinked node_modules is skipped without failing.
    nm_target = tmp_path / "nm_target"
    nm_target.mkdir()
    (tools / "node_modules").symlink_to(nm_target)
    assert agh.find_js_files(tmp_path) == []

    # Symlinked .js file is refused.
    link_js = tools / "evil.js"
    link_js.symlink_to(outside)
    with pytest.raises(agh._UnsafeFileError):
        agh.find_js_files(tmp_path)
    monkeypatch.setattr(agh, "__file__", str(tools / "add_generated_header.py"))
    stderr = io.StringIO()
    with patch.object(sys, "stderr", stderr):
        assert agh.main(["--check"]) == 1
    assert "error:" in stderr.getvalue()
    link_js.unlink()

    # FIFO named .js is refused.
    fifo_js = tools / "pipe.js"
    os.mkfifo(fifo_js)
    with pytest.raises(agh._UnsafeFileError):
        agh.find_js_files(tmp_path)
    fifo_js.unlink()

    # Directory named .js is never collected as a JS file; regular .js files inside it still are.
    dir_js = tools / "folder.js"
    dir_js.mkdir()
    assert agh.find_js_files(tmp_path) == []
    nested_js = dir_js / "inside.js"
    nested_js.write_text("console.log(1);\n", encoding="utf-8")
    assert agh.find_js_files(tmp_path) == [nested_js]
    nested_js.unlink()
    dir_js.rmdir()

    # Symlinked subdirectory is refused.
    out_dir = tmp_path / "out_dir"
    out_dir.mkdir()
    sym_sub = tools / "sub"
    sym_sub.symlink_to(out_dir)
    with pytest.raises(agh._UnsafeFileError):
        agh.find_js_files(tmp_path)


# --- input / path / env validation & main() error paths ----------------------


def test_validation_helpers_and_truncation() -> None:
    good_home = os.path.abspath(os.sep + "work")
    assert agh._validate_home(good_home) == good_home
    with patch.dict(os.environ, {"HOME": good_home}, clear=False):
        assert agh._validate_home() == good_home

    for bad_home in (
        "",
        "relative/dir",
        "-dash",
        os.sep + "a" * agh.MAX_HOME_LEN,
        os.sep + ("\u00e9" * (agh.MAX_HOME_LEN // 2 + 1)),
        os.sep + "a\x00b",
        os.sep + "a\nb",
        os.sep + "a\u202eb",
        os.sep + "a\ud800b",
        os.sep + "a\udfffb",
        os.sep + "a/../b",
    ):
        assert agh._validate_home(bad_home) is None

    for bad_name in ("", ".", "..", "-opt.js", "a/b.js", "a\\b.js", "a\x00.js", "a\u202e.js", "a\ud800.js"):
        assert agh._validate_filename(bad_name) is None
    assert agh._validate_filename("rendered_dom_check.js") == "rendered_dom_check.js"

    for bad_path in ("", "-leading", "a/../b", "a\x00b", "a\x1fb", "a\u2066b", "a\ud800b"):
        assert agh._validate_path_str(bad_path) is None

    sample = "ab\u00e9\U0001f600cd"
    assert agh._truncate_utf8(sample, 5).encode("utf-8") == b"ab\xc3\xa9"
    assert agh._truncate_utf8("x\ud800y", 10) == "xy"
    assert agh._truncate_utf8("abcdef", 10, max_chars=3) == "abc"
    assert agh._truncate_utf8("abcdef", 0) == ""


def test_main_keyboard_interrupt_and_sanitized_stderr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools = tmp_path / "just" / "tools"
    tools.mkdir(parents=True)
    monkeypatch.setattr(agh, "__file__", str(tools / "add_generated_header.py"))

    with patch.object(agh, "find_js_files", side_effect=KeyboardInterrupt):
        assert agh.main([]) == 130

    # Bad __file__ rejected cleanly.
    monkeypatch.setattr(agh, "__file__", "bad\ud800path.py")
    err = io.StringIO()
    with patch.object(sys, "stderr", err):
        assert agh.main(["--check"]) == 1
    assert "error:" in err.getvalue()

    # Invalid UTF-8 file handled cleanly with exit code 1.
    monkeypatch.setattr(agh, "__file__", str(tools / "add_generated_header.py"))
    (tools / "bad.js").write_bytes(b"\xff\xfe\x00")
    err = io.StringIO()
    with patch.object(sys, "stderr", err):
        assert agh.main(["--check"]) == 1
    assert "error:" in err.getvalue()
    (tools / "bad.js").unlink()

    # Secret-like substring inside filename is sanitized before hitting stderr.
    gh_tok = _join("gh", "p_", "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV")
    (tools / f"{gh_tok}.js").write_text("console.log(1);\n", encoding="utf-8")
    err = io.StringIO()
    with patch.object(sys, "stderr", err):
        assert agh.main(["--check"]) == 1
    assert gh_tok not in err.getvalue()
    assert "[REDACTED]" in err.getvalue()


# --- diagnostic sanitizer tests ---------------------------------------------


def _sanitizer_cases() -> list[tuple[str, str, list[str], list[str]]]:
    u = _join("al", "ice")
    pw = _join("S3c", "ret!", "99x")
    tok = _join("AbC123", "XyZ789", "Qwe456")
    gh = _join("gh", "p_", "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV")
    ghf = _join("git", "hub_pat_", "11AA22BB33CC44DD55EE66FF")
    slk = _join("xo", "xb-", "123456-789012-AbCdEfGhIj")
    xapp = _join("xa", "pp-", "1-A123-456-AbCdEf")
    slack_short = _join("ser", "vices/T12AB/B34CD/aBcD1234")
    slack_gov_val = _join("Gov", "Sec", "ret99")
    slack_gov = _join("https", "://hooks.", "slack-", "gov.com/ser", "vices/T12345/B67890/", slack_gov_val)
    disc_wh = _join("https", "://disc", "ord.com/api/v10/web", "hooks/12345678901234567/DiscWhSec_99ab")
    disc_rel = _join("/api/v9/web", "hooks/12345678901234567/DiscRelSec_99ab")
    disc_bot = _join("MTAx", "MjM0NTY3ODkwMTIzNDU2Nzg", ".Ab12Cd.", "EfGhIjKlMnOpQrStUvWxYz012345")
    aws = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    age_s = _join("AGE-", "SEC", "RET-KEY-1", "QPZRY9X8", "GF2TVDW0", "S3JN54KH", "CE6MUA7L")
    jwt = _join("eyJ", "hbGciOiJIUzI1NiJ9", ".eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0.", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y")
    der = _join("MIIE", "A" * 76)
    pem_b = _join("-----", "BEGIN OPEN", "SSH ", "PRIV", "ATE KEY", "-----")
    pem_e = _join("-----", "END OPEN", "SSH ", "PRIV", "ATE KEY", "-----")
    pem_body = _join("b3BlbnNzaC1", "rZXktdjEAAAA", "BG5vbmU")
    ppk_hdr = _join("PuTTY-", "User-Key-", "File-3: ssh-ed25519")
    ppk_lines = _join("Priv", "ate-Lines: 1")
    ppk_lines_2 = _join("Priv", "ate-Lines: 2")
    ppk_body = _join("AAAA", "BcDeFgHiJkLmNoPqRsTuVwXyZ0123456789")
    ppk_mac = _join("Priv", "ate-MAC: deadbeef01234567")
    ppk_hash = _join("Priv", "ate-Hash: deadbeef01234567")
    ppk_salt = _join("Arg", "on2-Salt: 0123456789abcdef")
    ppk_key_val = _join("keyBlob", "99test")
    ppk_key = _join("Priv", "ate-Key: ", ppk_key_val)
    hdr_auth = _join("Auth", "orization")
    hdr_xauth = _join("X-Auth-", "Tok", "en")
    hdr_ovh_app = _join("X-Ovh-", "Application")
    hdr_ovh_con = _join("X-Ovh-", "Consumer")
    hdr_ovh_sig = _join("X-Ovh-", "Sig", "nature")
    k_tok = _join("tok", "en")
    k_pw = _join("pa", "ssword")
    k_dbpw = _join("database_", "pa", "ssword")
    k_env = _join("MY_APP_", "TOK", "EN")
    s_br = _join("Bea", "rer")
    s_bs = _join("Ba", "sic")
    basic_b64 = _join("dXNlc", "jpwYX", "NzMTIz")
    di_kw = _join("Di", "gest")
    u_kw = _join("user", "name")
    r_kw = _join("resp", "onse")
    n_kw = _join("non", "ce")

    return [
        (
            "ansi_osc_csi_bidi_ctrl_surr",
            f"\x1b]0;title\x07\x1b[31m{gh[:5]}\x1b[0m{gh[5:]}\u202e\x00\ud800",
            [gh, "\x1b", "\u202e", "\x00", "\ud800"],
            [],
        ),
        (
            "ppk_cr",
            _join(ppk_hdr, "\rEncryption: none\r", ppk_lines, "\r", ppk_body, "\r", ppk_mac),
            [ppk_body, "deadbeef01234567", "\r"],
            ["[REDACTED]"],
        ),
        (
            "ppk_crlf",
            _join(ppk_hdr, "\r\n", ppk_body, "\r\n", ppk_mac, "\r\nafter"),
            [ppk_body, "deadbeef01234567"],
            ["after"],
        ),
        (
            "ppk_lit_r",
            _join(ppk_hdr, r"\r", ppk_lines, r"\r", ppk_body, r"\r", ppk_mac, r"\rok"),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        (
            "ppk_lit_rn",
            _join(ppk_hdr, r"\r\n", ppk_body, r"\r\n", ppk_mac, r"\r\nok"),
            [ppk_body, "deadbeef01234567"],
            ["ok"],
        ),
        ("ppk_unclosed", _join(ppk_hdr, "\r", ppk_body), [ppk_body], ["[REDACTED]"]),
        (
            "ppk_headerless_lines",
            _join(ppk_lines, "\n", ppk_body, "\n", ppk_mac),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        (
            "ppk_headerless_bad_tail",
            _join(ppk_lines_2, "\r", ppk_body, "\r", ppk_salt, "\r", ppk_key),
            [ppk_body, "0123456789abcdef", ppk_key_val],
            ["[REDACTED]"],
        ),
        (
            "ppk_headerless_esc_r",
            _join(ppk_lines, r"\r", ppk_body, r"\r", ppk_mac),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        (
            "ppk_headerless_hash_esc_n",
            _join(ppk_lines, r"\n", ppk_body, r"\n", ppk_hash),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        (
            "ppk_mac_only",
            _join(ppk_body, "\n", ppk_mac),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        (
            "ppk_mac_only_lit_r",
            _join(ppk_body, r"\r", ppk_hash),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        ("pem_block", _join(pem_b, "\n", pem_body, "\n", pem_e, " done"), [pem_body, pem_b], ["done"]),
        ("pem_unclosed", _join(pem_b, "\n", pem_body), [pem_body], ["[REDACTED]"]),
        ("der_b64_pkcs8_80_eq", _join("key=", der), [der], ["key=[REDACTED]"]),
        ("der_b64_pkcs8_80_bare", der, [der], ["[REDACTED]"]),
        ("key_b64_blob_80", _join("key=", "MIIE", "B" * 76), ["B" * 40], ["key=[REDACTED]"]),
        ("age_secret", _join("k=", age_s), [age_s], ["k=[REDACTED]"]),
        ("slack_wh_short", slack_short, ["aBcD1234", "T12AB"], ["[REDACTED]"]),
        ("slack_gov", slack_gov, [slack_gov_val, "T12345"], ["[REDACTED]"]),
        ("slack_xoxb", f"x={slk}", [slk], ["x=[REDACTED]"]),
        ("slack_xapp", f"x={xapp}", [xapp], ["x=[REDACTED]"]),
        ("discord_wh", disc_wh, ["DiscWhSec_99ab", "12345678901234567"], ["[REDACTED]"]),
        ("discord_rel", disc_rel, ["DiscRelSec_99ab", "12345678901234567"], ["[REDACTED]"]),
        ("discord_bot", f"bot {disc_bot}", [disc_bot], ["bot [REDACTED]"]),
        ("gh_pat", gh, [gh], ["[REDACTED]"]),
        ("gh_fine", ghf, [ghf], ["[REDACTED]"]),
        ("aws_akia", f"id={aws}", [aws], ["id=[REDACTED]"]),
        ("jwt", f"j={jwt}", [jwt], ["j=[REDACTED]"]),
        (
            "digest",
            _join(hdr_auth, ": ", di_kw, " ", u_kw, '="u1", ', r_kw, '="', tok, '"'),
            [tok, "u1"],
            [_join(di_kw, " [REDACTED]")],
        ),
        (
            "digest_standalone",
            _join(di_kw, " ", u_kw, '="u1", realm="r1", ', n_kw, '="n1", ', r_kw, '="', tok, '"'),
            [tok, "u1", "n1"],
            [_join(di_kw, " [REDACTED]")],
        ),
        (
            "dbl_bracket_auth_digest",
            _join("[[", hdr_auth, ": ", di_kw, " ", u_kw, '="a", ', r_kw, '="', tok, '"]]'),
            [tok],
            [_join(di_kw, " [REDACTED]")],
        ),
        ("dbl_bracket_digest", _join("[[", gh, "]]@sha256:abcdef"), [gh, "[["], ["[REDACTED]@sha256:abcdef"]),
        ("dbl_bracket_digest_tok", _join("[[", tok, "]]@sha256:abcdef"), [tok, "[["], ["[REDACTED]@sha256:abcdef"]),
        (
            "dbl_bracket_digest_upw",
            _join("[[", u, ":", pw, "]]@sha256:abcdef"),
            [pw, "[["],
            ["[REDACTED]@sha256:abcdef"],
        ),
        ("env_tok", _join(k_env, "=", tok), [tok], ["[REDACTED]"]),
        ("env_export_tok", _join("export ", k_env, '="', tok, '"'), [tok], ['"[REDACTED]"']),
        ("env_export_quoted_key", _join('export "', k_env, '"="', tok, '"'), [tok], ['"[REDACTED]"']),
        ("env_export_squote_key", _join("export '", k_env, "'='", tok, "'"), [tok], ["'[REDACTED]'"]),
        ("yaml_pw", _join(k_dbpw, ": ", pw), [pw], ["[REDACTED]"]),
        ("json_tok", _join('{"', k_tok, '": "', tok, '"}'), [tok], ['"[REDACTED]"']),
        ("json_pw", _join('{"', k_pw, '": "', pw, '"}'), [pw], ['"[REDACTED]"']),
        ("json_esc_kv", _join(r"{\"", k_pw, r"\":\"", pw, r"\"}"), [pw], [r"\"[REDACTED]\""]),
        ("json_esc_kv_2", _join(r'\\"', k_tok, r'\\":\\"', tok, r'\\"'), [tok], [r'\\"[REDACTED]\\"']),
        ("colon_dbl_open_yaml", _join(k_tok, ": ", '"', tok), [tok], ['"[REDACTED]']),
        ("colon_dbl_open_json", _join('"', k_tok, '": ', '"', tok), [tok], ['"[REDACTED]']),
        ("colon_dbl_open_esc_json", _join('\\"', k_tok, '\\":\\"', tok), [tok], ['\\"[REDACTED]']),
        ("colon_dbl_open_esc_nl", _join(k_tok, ": ", '"', tok, "\\r\\nnext"), [tok], ['"[REDACTED]\\r\\nnext']),
        ("eq_dbl_open_env", _join("API_", "TOK", "EN=", '"', tok), [tok], ['"[REDACTED]']),
        ("cli_u", _join("cu", "rl ", "-", "u ", u, ":", pw, " https://example.com"), [pw, u], ["-u [REDACTED]"]),
        ("cli_u_attached", _join("cu", "rl ", "-", "u", u, ":", pw, " https://example.com"), [pw, u], ["-u[REDACTED]"]),
        ("cli_u_spaced", _join("cu", "rl ", "-", "u   ", u, ":", pw, " https://example.com"), [pw, u], ["[REDACTED]"]),
        (
            "cli_u_spaced_colon",
            _join("cu", "rl ", "-", "u ", u, ": ", tok, " https://example.com"),
            [tok, u],
            ["-u [REDACTED]"],
        ),
        ("cli_u_spaced_both", _join("cu", "rl ", "-", "u ", u, " : ", tok), [tok, u], ["-u [REDACTED]"]),
        ("cli_u_spaced_quoted", _join("cu", "rl ", "-", "u ", u, ': "', tok, '"'), [tok, u], ["-u [REDACTED]"]),
        (
            "cli_u_quoted",
            _join("cu", "rl ", "-", 'u "', u, ":", pw, '" https://example.com'),
            [pw, u],
            ['"[REDACTED]"'],
        ),
        (
            "cli_u_single_quoted",
            _join("cu", "rl ", "-", "u '", u, ":", pw, "' https://example.com"),
            [pw, u],
            ["'[REDACTED]'"],
        ),
        ("cli_u_unclosed_quote", _join("cu", "rl ", "-", 'u "', tok), [tok], ['"[REDACTED]']),
        ("cli_long_unclosed_quote", _join("tool --", k_pw, "=", '"', tok), [tok], ['"[REDACTED]']),
        ("cli_hdr_quoted", _join("cu", "rl ", "-", 'H "', hdr_auth, ": ", s_br, " ", tok, '"'), [tok], ["[REDACTED]"]),
        ("cli_hdr_unquoted", _join("cu", "rl ", "-", "H ", hdr_xauth, ":", tok, " ok"), [tok], ["ok"]),
        ("trail_cli_colon", _join("cu", "rl ", "-", "u ", "u1:p1", ": next"), ["p1"], ["-u [REDACTED]: next"]),
        ("trail_cli_pipe", _join("cu", "rl ", "-", "u ", "u1:p1", "|next"), ["p1"], ["-u [REDACTED]|next"]),
        (
            "trail_brack",
            _join("[cu", "rl ", "-", "u ", u, ":", pw, "]"),
            [pw],
            [_join("[cu", "rl ", "-", "u [REDACTED]]")],
        ),
        ("crlf_hdr_real", _join("GET /\r\n", hdr_auth, ": ", s_br, " ", tok, "\r\nHost: x"), [tok], ["Host: x"]),
        ("crlf_hdr_lit", _join("GET /\\r\\n", hdr_auth, ": ", s_bs, " ", tok, "\\r\\nHost: x"), [tok], ["Host: x"]),
        ("crlf_hdr_pct", _join("x%0d%0a", hdr_xauth, ": ", tok, "%0d%0ay"), [tok], ["[REDACTED]"]),
        (
            "crlf_hdr_start_secret_next",
            _join(hdr_auth, ": ", s_br, " ", tok, "\r\n", hdr_xauth, ": ", pw),
            [tok, pw],
            ["[REDACTED]"],
        ),
        ("inline_auth_hdr", _join("err ", hdr_auth, ": ", s_br, " ", tok, " next"), [tok], ["next"]),
        ("prose_bearer", _join("got ", s_br, " ", tok, " err"), [tok], ["[REDACTED]"]),
        ("prose_basic", _join("got ", s_bs, " ", basic_b64), [basic_b64], ["[REDACTED]"]),
        ("prose_tok_copula", _join("the ", k_tok, " is ", tok, " now"), [tok], ["[REDACTED]"]),
        ("prose_tok_using", _join("using ", k_tok, " ", tok), [tok], ["[REDACTED]"]),
        ("ovh_app_colon", _join(hdr_ovh_app, ": ", tok), [tok], ["[REDACTED]"]),
        ("ovh_con_nocolon", _join(hdr_ovh_con, " ", tok), [tok], ["[REDACTED]"]),
        ("ovh_sig_nocolon", _join(hdr_ovh_sig, " ", "$1$", tok), [tok], ["[REDACTED]"]),
        ("hdr_x_auth_token_nocolon", _join(hdr_xauth, " ", tok), [tok], ["[REDACTED]"]),
        ("trail_q_dot_space", _join("https", "://example.com/?", k_tok, "=", tok, "?. next"), [tok], ["?. next"]),
        ("dbl_slash_eq_red_sp", _join("https", "://=", tok, " next"), [tok], ["next"]),
        ("dbl_slash_eq_red_sp_tok", _join("//=", "[REDACTED] ", tok), [tok], ["//=[REDACTED] [REDACTED]"]),
        (
            "dbl_slash_eq_red_sp_at",
            _join("//=", "[REDACTED] ", tok, " @example.invalid/p"),
            [tok],
            ["//[REDACTED]@example.invalid/p"],
        ),
        (
            "eq_dbl_slash_rr_sp",
            _join("=//", "[REDACTED] ", "[REDACTED] ", tok),
            [tok],
            ["=//[REDACTED] [REDACTED] [REDACTED]"],
        ),
        (
            "eq_dbl_slash_rr_sp_uri",
            _join("https://=", "[REDACTED] ", "[REDACTED] ", tok, " @example.invalid"),
            [tok],
            ["https://[REDACTED]@example.invalid"],
        ),
        ("dbl_slash_eq_already_red", _join("https", "://=[REDACTED] next"), [], ["https://=[REDACTED] next"]),
        ("red_at_bare_tok", _join("https", "://[REDACTED]@", tok), [tok], ["[REDACTED]@[REDACTED]"]),
        ("red_smug_at_slash", _join("[REDACTED]@", tok, "/path"), [tok], ["[REDACTED]@[REDACTED]/path"]),
        ("red_smug_slash_at", _join("[REDACTED]/", tok, "@example.invalid"), [tok], ["[REDACTED]@example.invalid"]),
        (
            "red_smug_pct_slash",
            _join("https://", "[REDACTED]%2f", tok, "%40example.invalid/p"),
            [tok, "[RE["],
            ["https://[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct252f_slash",
            _join("https://", "[REDACTED]%252f", tok, "%2540example.invalid/p"),
            [tok, "[REDA["],
            ["https://[REDACTED]%2540example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_upper",
            _join("https://", "[REDACTED]%2F", tok, "%40example.invalid/p"),
            [tok, "[RE["],
            ["https://[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_raw_at",
            _join("https://", "[REDACTED]%2f", tok, "@example.invalid/p"),
            [tok, "[RE["],
            ["https://[REDACTED]@example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_prefix",
            _join("https://", "[REDACTED]pre%2f", tok, "%40example.invalid/p"),
            [tok, "[REDAC["],
            ["https://[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_dbl",
            _join("https://", "[REDACTED]%2f%2f", tok, "%40example.invalid/p"),
            [tok, "[REDAC["],
            ["https://[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_bare",
            _join("[REDACTED]%2f", tok, "%40example.invalid/p"),
            [tok, "[RE["],
            ["[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_chained_floor",
            _join("[REDACTED]%2f", tok, "@[REDACTED]%2f", tok, "%40example.invalid/p"),
            [tok, "[RE["],
            ["[REDACTED]@[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_tok_sp",
            _join("[REDACTED] ", tok, " @example.invalid/path"),
            [tok],
            ["[REDACTED]@example.invalid/path"],
        ),
        (
            "red_smug_tok_sp_uri",
            _join("https://", "[REDACTED] ", tok, " @example.invalid/path"),
            [tok],
            ["https://[REDACTED]@example.invalid/path"],
        ),
        (
            "red_smug_tok_sp_uri_slash",
            _join("https://", "[REDACTED] ", tok, "/path"),
            [tok],
            ["https://[REDACTED] [REDACTED]/path"],
        ),
        ("https_sp_at_lead", _join("https", ":// ", u, ":", pw, "@example.com/p"), [pw, u], ["@example.com/p"]),
        ("https_sp_at_trail", _join("https", "://", u, ":", pw, " @example.com/p"), [pw, u], ["@example.com/p"]),
        (
            "enc1_userinfo_pw",
            _join("https", "%3a%2f%2f", u, "%3a", pw, "%40example.com%2fp"),
            [pw, u],
            ["%40example.com%2fp"],
        ),
        (
            "enc2_userinfo_pw",
            _join("https", "%253a%252f%252f", u, "%253a", pw, "%2540example.com%252fp"),
            [pw, u],
            ["%2540example.com%252fp"],
        ),
        (
            "enc2_userinfo_pw_upper",
            _join("HTTPS", "%253A%252F%252F", u, "%253A", pw, "%2540EXAMPLE.COM%252FP"),
            [pw, u],
            ["%2540EXAMPLE.COM%252FP"],
        ),
        (
            "double_at_userinfo",
            _join("https", "://", u, ":", "p@ss", "@example.com/p"),
            [_join("p", "@", "ss"), u],
            ["@example.com/p"],
        ),
        ("slash_only_pw_bare", _join("redis", "://", ":", pw, "/0"), [pw], ["/0"]),
        ("slash_only_3_pw", _join("https", "://", "/:", pw), [pw], ["[REDACTED]"]),
        ("slash_only_at_pw", _join("https", "://", "///", pw, "@example.com"), [pw], ["@example.com"]),
        ("at_slash_bare_1", _join("u", "@", "/", tok), [tok], ["@/[REDACTED]"]),
        ("at_slash_bare_3", _join("u", "@", "///", tok), [tok], ["@///[REDACTED]"]),
        (
            "at_slash_bare_pct_uri",
            _join("https://", tok, "%40example.invalid"),
            [tok],
            ["https://[REDACTED]%40example.invalid"],
        ),
        (
            "at_slash_bare_pct_uri_dbl",
            _join("https://", tok, "%2540example.invalid"),
            [tok],
            ["https://[REDACTED]%2540example.invalid"],
        ),
        (
            "at_slash_bare_pct_slash",
            _join("https://alice/", tok, "%40host"),
            [tok],
            ["https://alice/[REDACTED]%40host"],
        ),
        ("at_slash_bare_pct_empty_host", _join(tok, "%40%2fpath"), [tok], ["[REDACTED]%40%2fpath"]),
        ("at_slash_bare_pct_enc_slash", _join("a%2f", tok, "%40host"), [tok], ["a%2f[REDACTED]%40host"]),
        ("at_slash_bare_pct_colon_enc", _join("alice:pw%2f", tok, "%40host"), ["pw", tok], ["[REDACTED]%40host"]),
        ("at_slash_bare_raw_empty_host", _join(tok, "@/path"), [tok], ["[REDACTED]@/path"]),
        (
            "at_slash_bare_raw_slash",
            _join("alice/", tok, "@example.invalid"),
            [tok],
            ["alice/[REDACTED]@example.invalid"],
        ),
        ("at_slash_bare_raw_dotless", _join(tok, "@db/path"), [tok], ["[REDACTED]@[REDACTED]/path"]),
        ("dbl_bracket_bare_at", _join("[[", gh, "]]@", tok), [gh, tok, "[["], ["[REDACTED]"]),
        ("dbl_bracket_double_at", _join("[[[REDACTED]]]", "@", "foo", "@example.com"), ["foo", "[["], ["@example.com"]),
        ("dbl_bracket_redacted", "[[[REDACTED]]]", ["[["], ["[REDACTED]"]),
        (
            "age_secret_41_lower",
            _join("age-", "sec", "ret-key-1", "qpzry9x8", "gf2tvdw0", "s3jn54khc"),
            [_join("qpzry9x8", "gf2tvdw0", "s3jn54khc")],
            ["[REDACTED]"],
        ),
        (
            "age_secret_mixed",
            _join("Age-", "Sec", "ret-Key-1", "qpzry9x8", "gf2tvdw0", "s3jn54kh", "ce6mua7l"),
            [_join("qpzry9x8", "gf2tvdw0", "s3jn54kh", "ce6mua7l")],
            ["[REDACTED]"],
        ),
        (
            "discord_short_id",
            _join("https://disc", "ord.com/api/web", "hooks/12345/DiscShortSec_99ab"),
            ["DiscShortSec_99ab", "12345"],
            ["[REDACTED]"],
        ),
        (
            "discord_rel_short",
            _join("/api/web", "hooks/12345/DiscRelShort_99ab"),
            ["DiscRelShort_99ab", "12345"],
            ["[REDACTED]"],
        ),
        ("iso2022_ansi", "a\x1b(Bb\x1b$Bc\x1b$(Cd\x1b)0e", ["\x1b", "(B", "$B", "$(C", ")0"], ["abcde"]),
        (
            "http_userinfo_pct",
            _join("http://", u, ":", pw, "%2Fx@example.com/p"),
            [u, pw, "%2Fx"],
            ["http://[REDACTED]@example.com/p"],
        ),
        (
            "dbl_slash_eq_red_sp_x",
            _join("https://x=[REDACTED] ", tok, "@example.com/p"),
            [tok, "x="],
            ["https://[REDACTED]@example.com/p"],
        ),
        (
            "crlf_hdr_generic_next",
            _join(hdr_auth, ": ", s_br, " ", tok, "\r\nX-Next: ok"),
            [tok],
            [_join(hdr_auth, ": [REDACTED] X-Next: ok")],
        ),
        (
            "crlf_hdr_non_hdr_tail",
            _join(hdr_auth, ": [REDACTED] ", u, ":", pw),
            [u, pw],
            [_join(hdr_auth, ": [REDACTED]")],
        ),
        ("ovh_cons_key_q", _join('{"con', 'sumerKey": "', tok, '"}'), [tok], ['"[REDACTED]"']),
        ("ovh_app_key_q", _join('{"app', 'licationKey": "', tok, '"}'), [tok], ['"[REDACTED]"']),
        ("ovh_camel_cons_key_q", _join('{"ovhCon', 'sumerKey": "', tok, '"}'), [tok], ['"[REDACTED]"']),
        (
            "red_smug_slash_x",
            _join("https://[REDACTED]/", tok, "/x@example.com/p"),
            [tok],
            ["https://[REDACTED]@example.com/p"],
        ),
        (
            "red_smug_slash_inner_red",
            _join("https://[REDACTED]/", tok, "/[REDACTED]@example.com/p"),
            [tok],
            ["https://[REDACTED]@example.com/p"],
        ),
        ("red_smug_slash_bare_x", _join("[REDACTED]/", tok, "/x@example.com/p"), [tok], ["[REDACTED]@example.com/p"]),
        (
            "red_smug_slash_bare_inner",
            _join("[REDACTED]/", tok, "/[REDACTED]@example.com/p"),
            [tok],
            ["[REDACTED]@example.com/p"],
        ),
        ("red_smug_tok_sp_kv", _join(k_tok, "=[REDACTED] ", tok), [tok], [_join(k_tok, "=[REDACTED] [REDACTED]")]),
        (
            "red_smug_tok_sp_kv_next",
            _join(k_tok, "=[REDACTED] ", tok, " next"),
            [tok],
            [_join(k_tok, "=[REDACTED] [REDACTED] next")],
        ),
        (
            "red_smug_tok_sp_kv_multi",
            _join(k_tok, "=[REDACTED] ", tok, " ", pw),
            [tok, pw],
            [_join(k_tok, "=[REDACTED] [REDACTED] [REDACTED]")],
        ),
        (
            "red_smug_tok_sp_kv_chain",
            _join(k_tok, "=[REDACTED] api_key=[REDACTED] ", tok),
            [tok],
            [_join(k_tok, "=[REDACTED] api_key=[REDACTED] [REDACTED]")],
        ),
        (
            "prose_bearer_real_after_kw",
            _join("bea", "rer ", k_tok, " ", tok),
            [tok],
            [_join("bea", "rer ", k_tok, " [REDACTED]")],
        ),
        ("prose_bearer_colon_kw", _join("bea", "rer: ", k_tok), [k_tok], ["bea" + "rer: [REDACTED]"]),
        ("trail_cli_comma", _join("cu", "rl ", "-", "u ", "u1:p1", ", done"), ["p1"], ["-u [REDACTED], done"]),
        ("trail_cli_semi", _join("cu", "rl ", "-", "u ", "u1:p1", "; done"), ["p1"], ["-u [REDACTED]; done"]),
        ("trail_cli_dot", _join("cu", "rl ", "-", "u ", "u1:p1", ". done"), ["p1"], ["-u [REDACTED]. done"]),
        ("trail_cli_paren", _join("(cu", "rl ", "-", "u ", "u1:p1", ")"), ["p1"], ["(curl -u [REDACTED])"]),
        ("trail_cli_tok_dot", _join("cu", "rl ", "-", "u ", tok, ". done"), [tok], ["-u [REDACTED]. done"]),
    ]


def test_sanitizer_redacts_all_classes_and_is_idempotent() -> None:
    cases = _sanitizer_cases()
    idem_mismatches: list[str] = []
    for name, raw, forbidden, required in cases:
        once = agh.sanitize_diagnostic(raw)
        twice = agh.sanitize_diagnostic(once)
        for bad in forbidden:
            assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
        for req in required:
            assert req in once, f"{name}: missing {req!r} in {once!r}"
        assert "\r" not in once, f"{name}: CR remained in {once!r}"
        if once != twice:
            idem_mismatches.append(f"{name}: once={once!r} != twice={twice!r}")
    assert idem_mismatches == []

    # Direct check of prefix_redacted_start anchor inside _redact_bare_at_slash.
    tok = _join("AbC123", "XyZ789", "Qwe456")
    raw_pct = _join("https://", "[REDACTED]pre%2f", tok, "%40example.invalid/p")
    bare_once = agh._redact_bare_at_slash(raw_pct)
    assert bare_once == "https://[REDACTED]%40example.invalid/p"
    assert agh._redact_bare_at_slash(bare_once) == bare_once

    benign_samples = [
        _join("key=", "MIIE", "B" * 75),
        "//=[REDACTED] tailKeep",
        "//=[REDACTED] next",
        _join("sha256 ", "di", "gest mismatch"),
        "https://[REDACTED] HTTP/1.1",
        "https://[REDACTED] https://example.invalid",
        "next=//example.invalid/path",
        "https://[REDACTED] returned 403",
        _join("TOK", "EN_TTL=3600 max_", "tok", "ens=100"),
        "https://[REDACTED]@example.com/api",
        "https://[REDACTED]@localhost:8080/api",
        "https://example.com:8443/api",
        "https://[::1]:8080/api",
        _join("git push -", "u origin main"),
        _join("git -C /repo push -", "u upstream main"),
        _join("the ", "tok", "en length is 42 items"),
        _join("tok", "en expired while checking ", "Ba", "sic auth setup"),
        _join("bea", "rer ", "tok", "en good news arrived"),
        _join("bea", "rer auth failed"),
        "https://[REDACTED]/api/v1/users",
        "https://[REDACTED]/api/v1?email=a@example.com",
        _join("tok", "en=[REDACTED] status=401"),
        _join("tok", "en=[REDACTED] returned"),
    ]
    for sample in benign_samples:
        assert agh.sanitize_diagnostic(sample) == sample, f"over-redacted: {sample!r}"
    assert agh.sanitize_diagnostic("[[REDACTED]]") == "[REDACTED]"

    mixed_cmd = _join("git push -", "u origin main; cu", "rl ", "-", "u ", "al", "ice", ":", "Sec", "99tok")
    assert agh.sanitize_diagnostic(mixed_cmd) == _join("git push -", "u origin main; cu", "rl ", "-", "u [REDACTED]")

    # Bytes input decoding uses UTF-8 replacement.
    assert agh.sanitize_diagnostic(b"ok\xff") == "ok\ufffd"


def test_sanitizer_timing_linear_at_50k() -> None:
    n = 50_000
    vectors = {
        "brackets": "[" * n,
        "brackets_red": "[" * (n // 2 - 4) + "REDACTED" + "]" * (n // 2 - 4),
        "redacted_rep": "[REDACTED]" * 5000,
        "brackets_word": "[" * 25000 + "REDACTED" + "[" * 25000,
        "dbl_brack_open_at": "[[" * 24999 + "@",
        "at": "@" * n,
        "at_rep": "a@b@" * 12500,
        "pct40": "%40" * (n // 3),
        "pct40_rep": "a%40" * 12500,
        "pct2540": "%2540" * (n // 5),
        "pct2540_rep": "a%2540" * 8333,
        "pct_mixed_rep": "a@b%40c%2540" * 4166,
        "pct_mixed_50k": "https://" + "%252f%2540" * 5000 + "example.com",
        "enc2_https_rep_2630": "https://%253a%2540" * 2630,
        "https_ats_sp_50k": "https://" + "@ " * 25000,
        "colon_dbl_open_50k": _join("tok", 'en: "') * 6250,
        "colon_dbl_uncl_50k": _join("tok", 'en: "') + "a" * n,
        "eq_dbl_open_50k": _join("TOK", 'EN="') * 7142,
        "red_sp_at_50k": " " * 25000 + "@ " * 12500,
        "red_rep_50k": "https://=[REDACTED] " * 2500,
        "eq_red_rep": "//=" + ("[REDACTED] " * 4000) + "next",
        "key_rep_50k": "key=" * 12500,
        "digest_rep_50k": _join("Di", "gest ", "user", 'name="a", ') * 2380,
        "digest_unclosed": _join("Di", "gest ", "user", 'name="', "a" * n),
        "digest_chain": _join("Di", "gest ", _join("user", "name=a, ") * 4000, _join("resp", "onse=b")),
        "https_rep": "https://" * (n // 8),
        "https_long_no_at": "https://a:" + ("a" * n),
        "mii_rep": "MII" * (n // 3),
        "a_under": "a_" * (n // 2),
        "backslashes": "\\" * n,
        "json_esc_open": r"{\"a\":\"" * (n // 8),
        "escaped_quotes": ('\\"' + '\\\\\\"') * 8000,
        "ansi_csi": "\x1b[" + "1;" * 24998 + "m",
        "ansi_osc": "\x1b]" * (n // 2),
        "ansi_osc_unterm": "\x1b]0;" + "x" * 49996,
        "ppk_rep": _join("PuTTY-", "User-Key-", "File-2:") * (n // 22),
        "ppk_lines_rep": _join("Priv", "ate-Lines: 1\n") * (n // 16),
        "pem_rep": _join("-----", "BEGIN OPEN", "SSH ", "PRIV", "ATE KEY", "-----") * (n // 34),
        "bearer_rep": _join("Bea", "rer ") * (n // 7),
        "tok_rep": _join("tok", "en ") * (n // 6),
        "cli_u_rep": _join("cu", "rl ", "-", "u ", "a ") * 5000,
        "git_push_u_50k": _join("git push ", _join("-", "u ") * 16_000),
        "dbl_slash_eq": "//=" * (n // 3),
        "dbl_slash_colon": "//:" * (n // 3),
        "at_slash": "@/" * (n // 2),
        "at_pct_slash": "@%2f" * (n // 4),
        "x_auth_rep": _join("X-Auth-", "Tok", "en ") * (n // 13),
        "slack_rep": _join("hooks.", "slack.com/", "ser", "vices/") * (n // 25),
        "discord_rep": _join("disc", "ord.com/", "api/web", "hooks/") * (n // 25),
        "userinfo_rep": _join("a", ":", "b", "@") * (n // 4),
        "https_userinfo_rep": _join("https://", "a", ":", "b", "@") * (n // 12),
        "kv_rep": "k=v " * (n // 4),
        "plain_mixed": "rc=0 path=/opt/app ok:true " * 1600,
        "red_smug_slash_no_at_50k": "https://[REDACTED]/https://[REDACTED]/" * 1300 + " @y",
        "red_smug_pct_no_at_50k": "https://a%2fhttps://a%2f" * 2000 + " @y",
        "red_smug_kv_rep_50k": _join("tok", "en=[REDACTED] ") * 2500,
        "slash_red_at_50k": "/a" * 20000 + "[REDACTED]/@b",
    }
    slow: list[str] = []
    for name, payload in vectors.items():
        t0 = time.perf_counter()
        out = agh.sanitize_diagnostic(payload)
        dt = time.perf_counter() - t0
        if dt >= 0.30:
            trials = [dt]
            for _ in range(2):
                t0 = time.perf_counter()
                agh.sanitize_diagnostic(payload)
                trials.append(time.perf_counter() - t0)
            dt = sorted(trials)[1]
        assert isinstance(out, str)
        if dt >= 0.30:
            slow.append(f"{name}={dt:.4f}s")
        assert agh.sanitize_diagnostic(out) == out, f"{name}: not idempotent"
    assert slow == [], f"Slow 50k timings: {', '.join(slow)}"

    def _best_of_3(sample: str) -> float:
        best = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            agh.sanitize_diagnostic(sample)
            elapsed = time.perf_counter() - t0
            if elapsed < best:
                best = elapsed
        return best

    scaling_cases = (
        (
            "pct_mixed",
            "https://" + "%252f%2540" * 1000 + "example.com",
            "https://" + "%252f%2540" * 4000 + "example.com",
        ),
        ("enc2_https_rep", "https://%253a%2540" * 400, "https://%253a%2540" * 1600),
    )
    for name, small, large in scaling_cases:
        t_small = _best_of_3(small)
        t_large = _best_of_3(large)
        limit = max(t_small * 8.0, 0.08)
        assert t_large < limit, f"{name}: 4x scaling {t_small:.4f}s -> {t_large:.4f}s (limit {limit:.4f}s)"
