"""Unit tests for hardened play_apps.py."""

from __future__ import annotations

import errno
import io
import json
import os
import signal
import stat
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
MOD_DIR = REPO_ROOT / "ansible_collections" / "stayturgid" / "play" / "plugins" / "modules"
if str(MOD_DIR) not in sys.path:
    sys.path.insert(0, str(MOD_DIR))

import play_apps as mod  # noqa: E402


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _run_module(mocker: Any, args: dict[str, Any], cmd_results: list[tuple[str, tuple[int, str, str]]] | None = None):
    payload = dict(args)
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": payload})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    commands: list[list[str]] = []
    captured: dict[str, Any] = {}

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> tuple[int, str, str]:
        cmd_list = list(cmd) if isinstance(cmd, (list, tuple)) else [str(cmd)]
        commands.append(cmd_list)
        joined = " ".join(cmd_list)
        for needle, result in cmd_results or []:
            if needle in joined:
                return result
        if "adb connect" in joined:
            return (0, "connected", "")
        if " shell true" in joined:
            return (0, "", "")
        if "pm list packages" in joined:
            return (0, "", "")
        if "install -r" in joined or "install-multiple" in joined:
            return (0, "Success", "")
        return (0, "", "")

    def fake_exit(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return captured, commands


# ---------------------------------------------------------------------------
# Diagnostic sanitizer: coverage, idempotency, preservation, O(N) timing
# ---------------------------------------------------------------------------


def _sanitizer_cases() -> list[tuple[str, str, str]]:
    tok = _join("Zz", "91", "Ab", "Cd", "Ef", "23", "Gh", "45")
    usr = _join("al", "ice")
    pwd = _join("p9", "X!", "k2", "Q")
    pw_slash = _join("p9", "/", "k2")
    xai_tok = _join("xa", "i-", "1234", "5678", "90ab", "cdef")
    glpat_tok = _join("gl", "pat-", "1234", "5678", "90ab", "cdef")
    ya29_tok = _join("ya", "29.", "1234", "5678", "90ab", "cdef")
    hf_tok = _join("hf", "_", "1234", "5678", "90ab", "cdef")
    npm_tok = _join("np", "m_", "1234", "5678", "90ab", "cdef")
    disc_tok = _join("M", "a" * 24, ".", "b" * 6, ".", "c" * 28)
    disc_o_tok = _join("O", "a" * 24, ".", "b" * 6, ".", "c" * 28)
    disc_long_tok = _join("M", "a" * 24, ".", "b" * 6, ".", "c" * 43)
    disc_mfa_tok = _join("mf", "a.", "a" * 40)
    sk_live_tok = _join("sk", "_", "live", "_", "1234", "5678", "90ab", "cdef")
    slk_hook = _join("https://", "hooks.slack.com", "/services/", "T00AA11BB", "/", "B00CC22DD", "/", "xyz987654321")
    hawk_mac = _join("6R4r", "V5iE", "hawk", "Mac9")
    pem_hdr = _join("-----BEG", "IN PRIV", "ATE KEY-----")
    pem_end = _join("-----E", "ND PRIV", "ATE KEY-----")
    pem_body = _join("QUJD", "REV", "GR0hJ")

    return [
        ("ansi_c1_ctrl", _join("\x1b[31merr\x1b[0m\x9b2J\u200b\ud800\u2028\u2029\x00"), "\x1b"),
        ("pem_block", _join(pem_hdr, "\n", pem_body, "\n", pem_end), pem_body),
        ("bearer", _join("Authorization: ", "Bear", "er ", tok), tok),
        ("basic", _join("Authorization: ", "Bas", "ic ", tok), tok),
        ("digest", _join("Authorization: ", "Dig", "est ", 'username="', usr, '", nonce="', tok, '"'), tok),
        ("st_hawk", _join("Authorization: ", "Ha", "wk ", 'id="', usr, '", mac="', hawk_mac, '"'), hawk_mac),
        ("custom_auth", _join("Authorization: ", "Custom", "Scheme ", tok), tok),
        ("auth_quoted", _join('Authorization: "', "Bear", "er ", tok, '"'), tok),
        ("auth_quoted_key", _join('"Authorization": "', "Bear", "er ", tok, '"'), tok),
        ("auth_json_esc", _join('\\"Authorization\\": \\"', "Bear", "er ", tok, '\\"'), tok),
        ("cookie", _join("Cookie: ", "sid=", tok, "; theme=dark"), tok),
        ("set_cookie", _join("Set-Cookie: ", "sid=", tok, "; HttpOnly"), tok),
        ("x_api_key", _join("X-API-Key: ", tok), tok),
        ("x_auth_token", _join("X-Auth-Token: ", tok), tok),
        ("hdr_x_goog_key", _join("X-Goog-Api-", "Key: ", tok), tok),
        ("hdr_api_key_sp", _join("API ", "Key: ", tok), tok),
        ("hdr_api_key_multi_sp", _join("API  ", "Key: ", tok), tok),
        ("yaml_secret", _join("sec", "ret: ", tok), tok),
        ("yaml_pw", _join("pass", "word: ", pwd), pwd),
        ("yaml_token", _join("to", "ken: ", tok), tok),
        ("yaml_apikey", _join("api_", "key: ", tok), tok),
        ("json_token", _join('{"to', 'ken": "', tok, '"}'), tok),
        ("json_apikey", _join('{"api_', 'key": "', tok, '"}'), tok),
        ("json_pw", _join('{"pass', 'word": "', pwd, '"}'), pwd),
        ("json_secret", _join('{"sec', 'ret": "', tok, '"}'), tok),
        ("json_secret_esc_nl", _join('{"a":"x\\nsec', "ret: ", tok, '"}'), tok),
        ("standalone_bearer_json", _join('{"bear', 'er": "', tok, '"}'), tok),
        ("standalone_bearer_esc_nl", _join('{"msg":"x\\nBear', "er ", tok, '"}'), tok),
        ("standalone_bearer_nl", _join("Bear", "er\n", tok), tok),
        ("q_key", _join("https://example.com/api?k", "ey=", tok), tok),
        ("q_code", _join("https://example.com/cb?co", "de=", tok), tok),
        ("q_code_amp", _join("https://example.com/cb?exit=1&co", "de=", tok), tok),
        ("q_next_pct1", _join("https://example.com/l?next=%2Fcb%3Fco", "de%3D", tok), tok),
        ("q_next_pct2", _join("https://example.com/l?next=%252Fcb%253Fto", "ken%253D", tok), tok),
        ("uri_q_x_goog_sig", _join("https://storage.googleapis.com/b/o?X-Goog-Signa", "ture=", tok, "&x=1"), tok),
        ("uri_q_otp", _join("https://example.com/verify?o", "tp=", tok, "&x=1"), tok),
        ("uri_q_auth_code", _join("https://example.com/cb?auth_", "code=", tok, "&x=1"), tok),
        ("uri_q_hmac", _join("https://example.com/hook?hm", "ac=", tok, "&x=1"), tok),
        ("bare_q_enc_1", _join("to", "ken%3D", tok), tok),
        ("slash_only_pw", _join("https://", usr, ":/", "@host.example/path"), usr),
        ("empty_user_slash_pw", _join("https://", ":", pwd, "/", "@host.example/path"), pwd),
        ("slash_in_pw", _join("https://", usr, ":", pw_slash, "@host.example/path"), pw_slash),
        ("at_slash_bare", _join("https://", usr, "@", "/", "@host.example/path"), usr),
        ("bare_u_p_host", _join(usr, ":", pwd, "@db.internal:5432"), pwd),
        ("uri_proto_rel", _join("//", usr, ":", pwd, "@host.example/path"), pwd),
        ("uri_bs_slash", _join("https:\\/\\/", usr, ":", pwd, "@host.example/path"), pwd),
        ("uri_bs_slash_nested", _join("https://host.example\\/", usr, ":", pwd, "@other.example"), pwd),
        ("uri_bs_dbl", _join("https:\\\\", usr, ":", pwd, "@host.example/path"), pwd),
        ("enc_uri_pct1", _join("url=https%3A%2F%2F", usr, "%3A", pwd, "%40host.example%2Fp"), pwd),
        ("enc_uri_pct2", _join("url=https%253A%252F%252F", usr, "%253A", pwd, "%2540host.example%252Fp"), pwd),
        ("matrix_jsess", _join("https://example.com/app;jsession", "id=", tok), tok),
        ("bare_pct23", _join("https://example.com/cb%23access_", "token%3D", tok), tok),
        ("bare_pct2523", _join("https://example.com/cb%2523access_", "token%253D", tok), tok),
        ("bare_q_acc_pct", _join("access_", "token%3D", tok), tok),
        ("eq_dbl_slash_raw", _join("redirect=//", usr, ":", pwd, "@host.example"), pwd),
        ("eq_dbl_slash_pct1", _join("redirect%3D%2F%2F", usr, "%3A", pwd, "%40host.example"), pwd),
        ("pfx_xai", _join("err ", xai_tok), xai_tok),
        ("pfx_glpat", _join("err ", glpat_tok), glpat_tok),
        ("pfx_ya29", _join("err ", ya29_tok), ya29_tok),
        ("pfx_hf", _join("err ", hf_tok), hf_tok),
        ("pfx_npm", _join("err ", npm_tok), npm_tok),
        ("pfx_discord", _join("err ", disc_tok), disc_tok),
        ("pfx_discord_o", _join("err ", disc_o_tok), disc_o_tok[:10]),
        ("pfx_discord_long", _join("err ", disc_long_tok), "ccc"),
        ("pfx_discord_mfa", _join("err ", disc_mfa_tok), "aaa"),
        ("st_sk_live", _join("err ", sk_live_tok), sk_live_tok),
        ("slk_hook_st", _join("hook=", slk_hook), "T00AA11BB"),
        ("cli_token_flag", _join("cmd --to", "ken ", tok), tok),
        ("cli_api_key_eq", _join("cmd --api-", "key=", tok), tok),
        ("cli_u_pw", _join("cu", "rl ", "-", "u ", usr, ":", pwd, " https://example.com"), pwd),
        ("cli_u_pw_attached", _join("cu", "rl ", "-", "u", usr, ":", pwd, " https://example.com"), pwd),
        ("cli_user_pw", _join("cu", "rl ", "--us", "er ", usr, ":", pwd, " https://example.com"), pwd),
        ("cli_user_pw_eq", _join("cu", "rl ", "--us", "er=", usr, ":", pwd, " https://example.com"), pwd),
        ("cli_proxy_u_pw", _join("cu", "rl ", "-", "U ", usr, ":", pwd, " https://example.com"), pwd),
        ("cli_proxy_user_pw", _join("cu", "rl ", "--proxy-", "user ", usr, ":", pwd, " https://example.com"), pwd),
        ("apkeep_t_flag", _join("apkeep -a com.foo.app -t ", tok), tok),
        ("bearer_dquote_tok", _join("Bear", 'er "', tok, '"'), tok),
        ("bearer_nl_folded", _join("Bear", "er\n  ", tok), tok),
        ("red_smug_hdr", _join("Authorization: ", "Bear", "er [REDACTED]", tok), tok),
        ("red_smug_uri", _join("https://[REDACTED]", tok, "@host.example"), tok),
        ("red_smug_dbl_slash", _join("//[REDACTED]/", tok, "@host.example"), tok),
        ("red_smug_dbl_slash_nested", _join("http://a.example//[REDACTED]", tok, "@b.example"), tok),
        ("dbl_slash_red_sp", _join("// [REDACTED] ", tok, "@host.example"), tok),
        ("dbl_slash_red_pct20", _join("https://[REDACTED]%20", tok, "@host.example"), tok),
        ("red_smug_pct_at", _join("https://[REDACTED]", tok, "%40host.example"), tok),
        ("red_smug_pct_mixed", _join("https%3A%2F%2F[REDACTED]", tok, "@host.example"), tok),
        ("red_smug_pct_bare", _join("[REDACTED]", tok, "%40host.example"), tok),
        ("red_smug_kv", _join("to", "ken=[REDACTED]", tok), tok),
        ("red_smug_bearer", _join("Bear", "er [REDACTED]", tok), tok),
        ("red_smug_cli", _join("cmd --to", "ken [REDACTED]", tok), tok),
        ("dbl_brack_bearer", _join("Bear", "er [[", tok, "]]"), tok),
        ("dbl_brack_uri", _join("https://[[", tok, "]]@host.example"), tok),
        ("dbl_brack_kv", _join("to", "ken=[[", tok, "]]"), tok),
        ("dbl_brack_red", _join("to", "ken=[[REDACTED]]"), "[[REDACTED]]"),
        ("multiline_hdr", _join("Authorization: ", "Bear", "er ", tok, "\n  cont", tok, "\nHost: example.com"), tok),
        ("crlf_hdr", _join("Authorization: ", "Bear", "er ", tok, "\r\n\tcont", tok, "\r\nHost: example.com"), tok),
    ]


@pytest.mark.parametrize(("name", "sample", "forbidden"), _sanitizer_cases())
def test_sanitize_diagnostic_redacts_and_is_idempotent(name: str, sample: str, forbidden: str) -> None:
    once = mod.sanitize_diagnostic(sample)
    twice = mod.sanitize_diagnostic(once)
    assert forbidden not in once, f"{name} leaked secret material: {once!r}"
    assert once == twice, f"{name} not idempotent: {once!r} != {twice!r}"


def test_sanitize_diagnostic_preserves_clean_strings() -> None:
    git_ssh = _join("git@", "github.com:org/repo.git")
    ssh_uri = _join("ssh://git@", "github.com/org/repo.git")
    https_clean = "https://example.com/path/to/resource?page=2&sort=asc#section"
    clean_samples = [
        git_ssh,
        ssh_uri,
        https_clean,
        "alice@example.com",
        "com.google.android.apps.authenticator2",
        "adb connect 127.0.0.1:5555",
        "arch=arm64-v8a",
        "exit code=0 status=ok",
        "https://example.com/@author/post",
    ]
    assert len(clean_samples) == 9
    for sample in clean_samples:
        assert mod.sanitize_diagnostic(sample) == sample
        assert mod.sanitize_diagnostic(mod.sanitize_diagnostic(sample)) == sample
    for extra in (
        "adb -s dev install -r --user 0 /tmp/a.apk",
        "python -u script.py",
        "python -u https://example.com/run",
        "status code=200 ok",
        "Bearer\nHost: example.com",
    ):
        assert mod.sanitize_diagnostic(extra) == extra


def test_sanitize_diagnostic_linear_time_adversarial() -> None:
    pem_hdr = _join("-----BEG", "IN PRIV", "ATE KEY-----")
    uri_up = _join("https://", "u", ":", "p", "@")
    cases = {
        "https_bare_at_50k": "https://" + ("a" * 50000) + "@host.example",
        "enc_https_bare_at_50k": "https%3A%2F%2F" + ("a" * 50000) + "%40host.example",
        "https_ats_up_8k": "https://" + (_join("a", ":", "b", "@") * 2000) + "host.example",
        "https_multi_up_8k": (uri_up * 8000) + "host.example",
        "auth_red_2700": "Authorization: " + ("[REDACTED]" * 2700),
        "token_eq_5000": _join("to", "ken=") * 5000,
        "50k_pem_hdr": pem_hdr + ("A" * 50000),
        "50k_query": "?" + ("a=1&" * 12500),
        "100k_query": "?" + ("a=1&" * 25000),
        "50k_auth_nl": "Authorization: " + ("\n " * 25000),
        "50k_cookie": "Cookie: " + ("a=b; " * 10000),
        "50k_eq": "=" * 50000,
        "100k_eq": "=" * 100000,
        "50k_colon": ":" * 50000,
        "100k_colon": ":" * 100000,
        "50k_pct40": "%40" * 16666,
        "50k_json_esc": '\\"a\\":\\"b\\",' * 5000,
        "uri_100k": "https://" + ("x" * 100000) + "/path?page=1",
        "enc_uri_100k": "https%3A%2F%2F" + ("x" * 100000) + "%40host.example",
    }
    for name, payload in cases.items():
        t0 = time.perf_counter()
        out = mod.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.08, f"{name} took {elapsed:.4f}s (>0.08s)"
        assert mod.sanitize_diagnostic(out) == out, f"{name} not idempotent"


# ---------------------------------------------------------------------------
# Strict validation & HOME checks
# ---------------------------------------------------------------------------


def test_validation_rejects_subclasses_controls_and_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError):
        mod._validate_package(_StrSub("com.example.app"))
    with pytest.raises(ValueError):
        mod._validate_package("-com.example.app")
    with pytest.raises(ValueError):
        mod._validate_package("com.example.app;id")
    with pytest.raises(ValueError):
        mod._validate_package("com.example.\x00app")
    with pytest.raises(ValueError):
        mod._validate_package("com.example.\u202eapp")
    with pytest.raises(ValueError):
        mod._validate_package("com.example.\ud800app")
    with pytest.raises(ValueError):
        mod._validate_device("-s")
    with pytest.raises(ValueError):
        mod._validate_device("dev;reboot")
    with pytest.raises(ValueError):
        mod._validate_executable("--exec")
    with pytest.raises(ValueError):
        mod._validate_executable("bin/../../evil")
    with pytest.raises(ValueError):
        mod._validate_apkeep_options("-f")
    with pytest.raises(ValueError):
        mod._validate_apkeep_options("arch=arm64;id")
    assert mod._validate_apkeep_options("arch=arm64-v8a,split_apk=true") == "arch=arm64-v8a,split_apk=true"
    with pytest.raises(ValueError):
        mod._validate_install_user("-1")
    assert mod._validate_install_user("0") == "0"
    assert mod._validate_install_user("current") == "current"

    for bad_timeout in (True, False, _IntSub(5), _FloatSub(5.0), 0, -1, float("inf"), float("nan"), 9999):
        with pytest.raises(ValueError):
            mod._validate_timeout(bad_timeout)
    assert mod._validate_timeout(30) == 30.0
    assert mod._validate_timeout(1.5) == 1.5

    for bad_home in (
        "relative/home",
        "/tmp/bad\x00home",
        "/tmp/bad\nhome",
        "/tmp/bad\rhome",
        "/tmp/bad\thome",
        "/tmp/../etc",
        "~/home",
        "",
    ):
        monkeypatch.setattr(mod.os, "environ", {"HOME": bad_home})
        with pytest.raises(ValueError):
            mod._validated_home()
        assert "HOME" not in mod._build_safe_env()
    monkeypatch.setattr(mod.os, "environ", {"HOME": _StrSub("/tmp")})
    with pytest.raises(ValueError):
        mod._validated_home()
    monkeypatch.setattr(mod.os, "environ", {"HOME": "/tmp/safe-home"})
    assert mod._safe_expanduser("~/.cache/stayturgid") == "/tmp/safe-home/.cache/stayturgid"
    with pytest.raises(ValueError):
        mod._safe_expanduser("~otheruser/.cache")


def test_package_installed_exact_match_and_shlex_quote() -> None:
    seen: list[list[str]] = []

    class FakeModule:
        def run_command(self, cmd: list[str]) -> tuple[int, str, str]:
            seen.append(cmd)
            return (0, "package:com.foo.app.extra\n", "")

    assert mod.package_installed(FakeModule(), "dev", "com.foo.app") is False
    assert seen
    assert seen[0][-1] == "com.foo.app"


def test_download_gplaycli_blocks_repo_root_escape(tmp_path: Path) -> None:
    class FakeModule:
        params = {
            "gplaycli_bin": "sub/../../outside.py",
            "repo_root": str(tmp_path),
            "gplaycli_config": "",
        }

        def run_command(self, cmd: list[str]) -> tuple[int, str, str]:
            return (0, "", "")

    with pytest.raises(ValueError):
        mod.download_gplaycli(FakeModule(), "com.example.app", str(tmp_path / "dl"))


# ---------------------------------------------------------------------------
# Safe I/O: O_NOFOLLOW, size limits, strict UTF-8, fsync_dir, XAPK safety
# ---------------------------------------------------------------------------


def test_safe_io_rejects_symlink_fifo_oversize_and_bad_utf8(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_bytes(b"hello")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(OSError):
        mod._open_regular_readonly(str(link))

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        mod._open_regular_readonly(str(fifo))

    with pytest.raises(ValueError, match="maximum allowed size"):
        mod._read_regular_bytes(str(real), max_bytes=2)

    bad_utf8 = tmp_path / "bad.txt"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        mod._read_regular_text_utf8(str(bad_utf8))


@pytest.mark.parametrize(
    "ignored_errno",
    [errno.EINVAL, errno.EROFS, errno.EBADF, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EOPNOTSUPP],
)
def test_fsync_dir_ignores_only_expected_errnos(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, ignored_errno: int
) -> None:
    def fake_fsync(fd: int) -> None:
        raise OSError(ignored_errno, "unsupported")

    monkeypatch.setattr(mod.os, "fsync", fake_fsync)
    mod._fsync_dir(str(tmp_path))


@pytest.mark.parametrize("fatal_errno", [errno.EIO, errno.ENOSPC])
def test_fsync_dir_reraises_io_and_nospc(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fatal_errno: int) -> None:
    def fake_fsync(fd: int) -> None:
        raise OSError(fatal_errno, "fatal")

    monkeypatch.setattr(mod.os, "fsync", fake_fsync)
    with pytest.raises(OSError) as excinfo:
        mod._fsync_dir(str(tmp_path))
    assert excinfo.value.errno == fatal_errno


def test_extract_xapk_valid_and_rejects_traversal_symlink_encrypted_dup(tmp_path: Path) -> None:
    good = tmp_path / "com.example.good.xapk"
    dest = tmp_path / "out"
    with zipfile.ZipFile(good, "w") as zf:
        zf.writestr("split_en.apk", b"en")
        zf.writestr("base.apk", b"base")
    extracted = mod.extract_xapk(str(good), str(dest))
    assert [os.path.basename(p) for p in extracted] == ["base.apk", "split_en.apk"]

    bad_trav = tmp_path / "trav.xapk"
    with zipfile.ZipFile(bad_trav, "w") as zf:
        zf.writestr("../evil.apk", b"x")
    with pytest.raises(ValueError, match="traversal"):
        mod.extract_xapk(str(bad_trav), str(tmp_path / "out_trav"))

    bad_sym = tmp_path / "sym.xapk"
    with zipfile.ZipFile(bad_sym, "w") as zf:
        info = zipfile.ZipInfo("link.apk")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(ValueError, match="symlink"):
        mod.extract_xapk(str(bad_sym), str(tmp_path / "out_sym"))

    bad_dup = tmp_path / "dup.xapk"
    with zipfile.ZipFile(bad_dup, "w") as zf:
        zf.writestr("a/base.apk", b"1")
        zf.writestr("b/base.apk", b"2")
    with pytest.raises(ValueError, match="duplicate"):
        mod.extract_xapk(str(bad_dup), str(tmp_path / "out_dup"))

    info_enc = zipfile.ZipInfo("base.apk")
    info_enc.flag_bits |= 0x1
    with pytest.raises(ValueError, match="encrypted"):
        mod._validate_xapk_member(info_enc, set())

    with pytest.raises(ValueError, match="compression ratio"):
        mod._atomic_write_stream(
            str(tmp_path / "bomb.apk"),
            io.BytesIO(b"A" * (mod.MAX_XAPK_RATIO_CHECK_BYTES + 10)),
            max_member_bytes=mod.MAX_XAPK_MEMBER_BYTES,
            total_written_before=0,
            max_total_bytes=mod.MAX_XAPK_TOTAL_BYTES,
            compress_size=100,
        )


def test_find_apk_and_splits_ignore_symlinks(tmp_path: Path) -> None:
    real = tmp_path / "com.foo.app.apk"
    real.write_bytes(b"apk")
    sym = tmp_path / "com.foo.app_link.apk"
    sym.symlink_to(real)
    assert mod.find_apk(str(tmp_path), "com.foo.app") == str(real)

    split_dir = tmp_path / "com.bar.app"
    split_dir.mkdir()
    base = split_dir / "com.bar.app.apk"
    base.write_bytes(b"base")
    split_sym = split_dir / "com.bar.app.sym.apk"
    split_sym.symlink_to(base)
    assert mod.find_split_apks(str(tmp_path), "com.bar.app") == []


# ---------------------------------------------------------------------------
# Subprocess hardening: killpg guard, env allowlist, bounded capture, timeout
# ---------------------------------------------------------------------------


def test_kill_process_group_guards_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(mod.os, "killpg", lambda pid, sig: calls.append((pid, sig)))

    for bad_pid in (-1, 0, 1, True, False, _IntSub(100), None, "100"):
        assert mod._kill_process_group(bad_pid, signal.SIGTERM) is False
    assert calls == []
    assert mod._kill_process_group(4242, signal.SIGTERM) is True
    assert calls == [(4242, signal.SIGTERM)]


def test_run_subprocess_bounded_env_allowlist_truncation_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_val = _join("leak", "_", "check", "_", "val")
    monkeypatch.setitem(os.environ, "UNALLOWLISTED_SECRET_VAR", secret_val)

    rc, out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import os; print(os.environ.get('UNALLOWLISTED_SECRET_VAR', 'MISSING'))"],
        timeout=5.0,
    )
    assert rc == 0
    assert out.strip() == "MISSING"
    assert secret_val not in err

    rc_soft, out_soft, _ = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.write('x' * 512)"],
        timeout=5.0,
        max_output_bytes=256,
    )
    assert rc_soft == 0
    assert "[output truncated]" in out_soft

    rc_t, out_t, _ = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.write('x' * 4096)"],
        timeout=5.0,
        max_output_bytes=256,
    )
    assert rc_t in (0, -signal.SIGTERM, -signal.SIGKILL)
    assert "[output truncated]" in out_t

    rc_to, _out_to, err_to = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        timeout=0.3,
    )
    assert rc_to == 124
    assert "timed out" in err_to


def test_run_cmd_redacts_timeout_and_sanitizes_output() -> None:
    tok = _join("secret", "Aas", "Token", "123")

    class FakeModule:
        def get_bin_path(self, name: str) -> str | None:
            return None

        def run_command(self, cmd: list[str]) -> tuple[int, str, str]:
            return (124, _join("Authorization: ", "Bear", "er ", tok), "")

    rc, text = mod.run_cmd(FakeModule(), ["apkeep", "-a", "com.foo.app", "-t", tok], timeout=5.0)
    assert rc == 124
    assert tok not in text
    assert "timed out" in text


def test_main_rejects_symlink_apk_and_invalid_device(mocker: Any, tmp_path: Path) -> None:
    real = tmp_path / "com.example.app.apk"
    real.write_bytes(b"apk")
    sym = tmp_path / "link.apk"
    sym.symlink_to(real)
    res, _ = _run_module(
        mocker,
        {
            "apps": [{"id": "com.example.app", "apk_path": str(sym)}],
            "device": "localhost:5555",
            "download_backend": "none",
        },
    )
    assert res["failed"] is True
    assert "regular file" in res["msg"] or "Too many levels of symbolic links" in res["msg"]

    res_bad, _ = _run_module(
        mocker,
        {
            "apps": [{"id": "com.example.app"}],
            "device": "-bad-device",
            "download_backend": "none",
        },
    )
    assert res_bad["failed"] is True
