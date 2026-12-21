"""Hardening tests for stayturgid.android_common.native_agent_config."""

from __future__ import annotations

import errno
import importlib.util
import json
import os
import stat
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = (
    REPO_ROOT
    / "ansible_collections"
    / "stayturgid"
    / "android_common"
    / "plugins"
    / "modules"
    / "native_agent_config.py"
)
SPEC = importlib.util.spec_from_file_location("native_agent_config_hardening", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _BoolLikeInt(int):
    pass


def _run_module(mocker, args, command_fn):
    """Drive mod.main() with mocked AnsibleModule I/O."""
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    captured = {}

    def fake_run_command(self, cmd, *a, **kw):
        return command_fn(cmd)

    def fake_exit(self, **kw):
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return captured


def _make_fake_module(tmpdir: str, run_command_fn=None):
    failures = []

    def fail_json(**kw):
        failures.append(kw)
        raise SystemExit(1)

    def get_bin_path(name, required=False):
        return None

    return SimpleNamespace(
        tmpdir=tmpdir,
        run_command=run_command_fn or (lambda cmd, *a, **kw: (0, "", "")),
        fail_json=fail_json,
        get_bin_path=get_bin_path,
        _failures=failures,
    )


# ---------------------------------------------------------------------------
# Strict iterative JSON pre-parse
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "[]",
        "123",
        '"str"',
        "true",
        "null",
        "not json",
        '{"targets":',
        "{} {}",
        "{} trailing",
        '{"a": 1,}',
        '{"a": [1,]}',
        '{"a": 01}',
        '{"a": -01}',
        '{"a": 1.}',
        '{"a": 1e}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e999}',
        '{"a": -1e999}',
        '{"a": 1.8e308}',
        '{"a": 1e999999999}',
        '{"a": ' + "9" * 65 + "}",
        '{"a": 0.' + "1" * 65 + "}",
        '{"a": "\\x41"}',
        '{"a": "b\nc"}',
        '{"a": "b\tc"}',
        '{"a": "\ud800"}',
        '{"a": "\\uD800"}',
        '{"a": "\\uDC00"}',
        '{"a": "\\uD800\\u0041"}',
        '{"a": "\\uD800\\uD800"}',
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        '{"targets": [], "t\\u0061rgets": []}',
        '{"\\uD83D\\uDE00": 1, "\U0001f600": 2}',
        '{"a":' * 17 + "{}" + "}" * 17,
        '{"a":[' + ",".join(["0"] * 4100) + "]}",
        '{"a":"' + "x" * (256 * 1024) + '"}',
    ],
)
def test_parse_config_rejects_adversarial_json(raw):
    assert mod.parse_config(raw) is None


@pytest.mark.parametrize("bad_input", [None, b"{}", 123, ["a"], {"a": 1}, _StrSub("{}")])
def test_parse_config_rejects_non_exact_str(bad_input):
    assert mod.parse_config(bad_input) is None


def test_parse_config_accepts_valid_objects():
    assert mod.parse_config("{}") == {}
    assert mod.parse_config('{"n": -0, "ok": true, "nil": null, "emoji": "\\uD83D\\uDE00"}') == {
        "n": 0,
        "ok": True,
        "nil": None,
        "emoji": "\U0001f600",
    }
    cfg = {"shizuku_pkg": "moe.shizuku.privileged.api", "targets": ["100.0.0.3:5555"]}
    assert mod.parse_config(json.dumps(cfg, indent=2)) == cfg


# ---------------------------------------------------------------------------
# Strict input validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "device",
    [
        "",
        " dev",
        "dev ",
        "-s",
        "--help",
        "dev;id",
        "dev|id",
        "dev&id",
        "dev$(id)",
        "dev`id`",
        "dev/sub",
        "dev\\sub",
        "a..b",
        "dev\x00x",
        "dev\tx",
        "dev\nx",
        "dev\rx",
        "dev\x1b[31m",
        "dev\x85x",
        "dev\u200bx",
        "dev\ud800x",
        "dev\u2028x",
        "dev\u2029x",
        "[notipv6]:5555",
        "[::1]:0",
        "[::1]:70000",
        "a" * 256,
        _StrSub("dev"),
    ],
)
def test_validate_device_rejects_unsafe_inputs(device):
    with pytest.raises(ValueError):
        mod._validate_device(device)


@pytest.mark.parametrize(
    "device",
    [
        "dev",
        "GN43T503430603PS",
        "100.124.55.39:5555",
        "[::1]:5555",
        "adb-1234-abc._adb-tls-connect._tcp",
        "Pixel 7a._adb-tls-connect._tcp",
    ],
)
def test_validate_device_accepts_valid_inputs(device):
    assert mod._validate_device(device) == device


@pytest.mark.parametrize(
    "pkg",
    [
        "",
        "org",
        "-org.example",
        "org..example",
        "org/example",
        "org.example;id",
        "org.example\t",
        "org.example\n",
        "org.example\r",
        "org.example\x00",
        "org.example\u202e",
        "org.example.1bad",
        "org.example.",
        "org.example ",
        _StrSub("org.stayturgid.agent"),
    ],
)
def test_validate_package_rejects_unsafe_inputs(pkg):
    with pytest.raises(ValueError):
        mod.external_config_path(pkg)


@pytest.mark.parametrize(
    "target",
    [
        "",
        "-host:5555",
        ":5555",
        "100.0.0.3:0",
        "100.0.0.3:65536",
        "100.0.0.3:05555",
        "100.0.0.3:5555;id",
        "100.0.0.3:5555\t",
        "100.0.0.3:5555\n",
        "100.0.0.3:5555\r",
        "100.0.0.3:5555 ",
        "host/path:5555",
        "a..b:5555",
        "bad host:5555",
        "[::1]:99999",
        "100.0.0.3:5555:extra",
    ],
)
def test_validate_target_rejects_unsafe_inputs(target):
    with pytest.raises(ValueError):
        mod.desired_config([target], "moe.shizuku.privileged.api")


def test_desired_config_accepts_valid_targets_and_tuple():
    out = mod.desired_config(("100.0.0.3:5555", "hd8.tailnet.ts.net", "[::1]:5555"), "moe.shizuku.privileged.api")
    assert out == {
        "shizuku_pkg": "moe.shizuku.privileged.api",
        "targets": ["100.0.0.3:5555", "hd8.tailnet.ts.net", "[::1]:5555"],
    }
    with pytest.raises(ValueError):
        mod.desired_config("100.0.0.3:5555", "moe.shizuku.privileged.api")
    with pytest.raises(ValueError):
        mod.desired_config(["100.0.0.3:5555"] * 257, "moe.shizuku.privileged.api")


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, 3601, float("nan"), float("inf"), float("-inf"), 1e9, 10**400, "180", _BoolLikeInt(10)],
)
def test_validate_timeout_rejects_invalid_values(bad_timeout):
    with pytest.raises(ValueError):
        mod._validate_timeout(bad_timeout)


def test_validate_timeout_accepts_bounded_numbers():
    assert mod._validate_timeout(180) == 180
    assert mod._validate_timeout(0.5) == 0.5


# ---------------------------------------------------------------------------
# Safe temporary staging I/O
# ---------------------------------------------------------------------------


def test_validate_tmpdir_accepts_dots_in_segment_and_rejects_traversal_or_symlink(tmp_path):
    dotted = tmp_path / "a..b"
    dotted.mkdir()
    assert mod._validate_tmpdir(str(dotted)) == str(dotted)

    link = tmp_path / "sym"
    link.symlink_to(dotted)
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(link))

    reg = tmp_path / "file"
    reg.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(reg))

    with pytest.raises(ValueError):
        mod._validate_tmpdir("relative/dir")
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(tmp_path / "a" / ".." / "b"))
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(dotted) + "\n")


def test_write_temp_config_mode_fsync_and_utf8_bounds(tmp_path):
    path = mod._write_temp_config(str(tmp_path), '{"targets": []}\n')
    try:
        st = os.lstat(path)
        assert stat.S_ISREG(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o600
        assert Path(path).read_text(encoding="utf-8") == '{"targets": []}\n'
    finally:
        os.unlink(path)

    with pytest.raises(ValueError):
        mod._write_temp_config(str(tmp_path), "\ud800")
    with pytest.raises(ValueError):
        mod._write_temp_config(str(tmp_path), "x" * (256 * 1024 + 1))
    with pytest.raises(ValueError):
        mod._write_temp_config(str(tmp_path), b"{}")


def test_fsync_ignores_only_supported_errnos(monkeypatch):
    for code in (errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
        monkeypatch.setattr(os, "fsync", lambda _fd, c=code: (_ for _ in ()).throw(OSError(c, "ignored")))
        mod._fsync_ignore_unsupported(3)

    monkeypatch.setattr(os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError(errno.EIO, "boom")))
    with pytest.raises(OSError) as excinfo:
        mod._fsync_ignore_unsupported(3)
    assert excinfo.value.errno == errno.EIO


def test_install_config_rejects_non_str_without_creating_temp_file(tmp_path):
    fake = _make_fake_module(str(tmp_path))
    with pytest.raises(SystemExit):
        mod.install_config(fake, "dev", "org.stayturgid.agent", 123)
    assert list(tmp_path.iterdir()) == []
    assert fake._failures and "local staging failed" in fake._failures[0]["msg"]


def test_install_config_cleans_up_temp_file_on_push_exception(tmp_path):
    def boom(_cmd):
        raise RuntimeError("push crashed")

    fake = _make_fake_module(str(tmp_path), run_command_fn=boom)
    with pytest.raises(RuntimeError, match="push crashed"):
        mod.install_config(fake, "dev", "org.stayturgid.agent", "{}\n")
    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------------------
# Module integration: quoting, atomic remote install, sanitized diagnostics
# ---------------------------------------------------------------------------


def test_main_installs_atomically_with_quoted_commands_and_sanitizes_errors(mocker):
    seen_cmds = []
    secret = _join("gh", "p_", "Z" * 28)
    cat_count = 0

    def command(cmd):
        nonlocal cat_count
        seen_cmds.append(cmd)
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            return (0, "package:org.stayturgid.agent\n", "")
        if "cat -- " in joined:
            cat_count += 1
            if cat_count == 1:
                return (1, "", "missing")
            return (0, json.dumps({"shizuku_pkg": "moe.shizuku.privileged.api", "targets": ["100.0.0.3:5555"]}), "")
        return (0, "", "")

    res = _run_module(mocker, {"device": "dev", "targets": ["100.0.0.3:5555"], "connect": False}, command)
    assert res == {
        "changed": True,
        "failed": False,
        "path": "/sdcard/Android/data/org.stayturgid.agent/files/peer.json",
    }
    shell_cmds = [c[-1] for c in seen_cmds if "shell" in c]
    install_cmd = next(c for c in shell_cmds if "mv -f -- " in c)
    assert "mkdir -p -- " in install_cmd
    assert "cp -- " in install_cmd
    assert "rm -f -- " in install_cmd
    assert "exit $rc" in install_cmd

    def fail_stage(cmd):
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            return (0, "package:org.stayturgid.agent\n", "")
        if "cat -- " in joined:
            return (1, "", "missing")
        if " push " in f" {joined} ":
            return (1, "", _join("\x1b[31mAuth", "orization: Bea", "rer ", secret, "\x1b[0m"))
        return (0, "", "")

    err_res = _run_module(mocker, {"device": "dev", "targets": ["100.0.0.3:5555"], "connect": False}, fail_stage)
    assert err_res["failed"] is True
    assert secret not in err_res["msg"]
    assert "\x1b" not in err_res["msg"]
    assert "[REDACTED]" in err_res["msg"]


def test_main_rejects_bad_device_before_calling_run_command(mocker):
    called = []
    res = _run_module(
        mocker,
        {"device": "-bad;id", "targets": [], "connect": False},
        lambda cmd: called.append(cmd) or (0, "", ""),
    )
    assert res["failed"] is True
    assert "invalid parameter" in res["msg"]
    assert called == []


# ---------------------------------------------------------------------------
# Diagnostic sanitizer: correctness, idempotence, benign preservation, timing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "benign",
    [
        "git@github.com:org/repo.git",
        "https://example.com/api/v1/items?page=2&sort=asc",
        "https://example.com/@alice",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "https://[::1]:8080/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "adb --user 0 shell id",
        "status: [REDACTED]",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "file:///var/tmp/doc.txt",
        "https://example.com/users/alice@example.com",
        "[foo, [REDACTED]]",
    ],
)
def test_sanitizer_preserves_benign_strings(benign):
    out = mod._sanitize_diagnostic(benign)
    assert out == benign
    assert mod._sanitize_diagnostic(out) == out


def test_sanitizer_redacts_all_secret_classes_and_is_idempotent():
    tok_gh = _join("gh", "p_", "A" * 28)
    tok_ai = _join("AI", "za", "0" * 28)
    tok_gl = _join("gl", "pat-", "B" * 22)
    tok_aws = _join("AK", "IA", "0123456789ABCDEF")
    tok_discord_24 = _join("M", "T" * 23, ".Ab12_3.", "Z" * 27)
    tok_discord_26_m = _join("M", "A" * 25, ".Cd34_5.", "Y" * 27)
    tok_discord_26_o = _join("O", "B" * 25, ".Ef56_7.", "X" * 27)
    tok_discord_19 = _join("M", "a" * 18, ".Gh78_9.", "W" * 32)
    tok_mfa = _join("mf", "a.", "Q" * 24)
    tok_jwt = _join("eyJ", "hbGciOiJIUzI1NiJ9", ".eyJ", "zdWIiOiIxMjM0NTYifQ", ".sig", "12345678")
    tok_basic_b64 = _join("dXN", "lcjp", "wYXNz")
    pw = _join("s3cr", "3tP", "ass99")
    user = _join("ali", "ceU", "ser")
    wh_tok = _join(pw, "AbCdEfGh", "IjKlMnOp")
    ppk_mac = _join("01234567", "89abcdef", "01234567", "89abcdef", "01234567")

    cases = [
        (_join("\x1b[31m\x85Au", "thorization:   Bea", "rer   ", pw, "\x1b[0m"), [pw, "\x1b", "\x85"]),
        (_join("Auth", "orization: Bea", "rer\n\t", pw, "\nHost: ok"), [pw]),
        (_join("Auth", "orization:\n  Bea", "rer ", pw, "\nHost: ok"), [pw]),
        (_join("headers:\n  Auth", "orization: Bea", "rer ", pw, "\n  Accept: */*"), [pw]),
        (_join('{\\"Auth', 'orization\\": \\"Bea', "rer ", pw, '\\", \\"ok\\": 1}'), [pw]),
        (_join("x-goog-api-key: ", tok_ai), [tok_ai]),
        (_join("x-goog-signature: ", pw), [pw]),
        (_join("x-amz-signature: ", pw), [pw]),
        (_join("Private-Token: ", tok_gl), [tok_gl]),
        (_join("api-key: ", pw), [pw]),
        (_join("API ", "Key: ", pw), [pw]),
        (_join("Cookie: sid=", pw, "\r\n\tmore=", user, "\r\nAccept: */*"), [pw, user]),
        (
            _join(
                "-----BEGIN ", "RSA PRIVATE ", "KEY-----\n", "MII", "E" * 40, "\n-----END ", "RSA PRIVATE ", "KEY-----"
            ),
            ["MII", "EEEE"],
        ),
        (
            _join("-----BEGIN ", "PRIVATE ", "KEY-----\n", "MII", "F" * 40, "\n-----END ", "PRIVATE ", "KEY-----"),
            ["MII", "FFFF"],
        ),
        (
            _join(
                "PuTTY-User-",
                "Key-File-2: ssh-rsa\nEncryption: none\nComment: test\n",
                "Public-Lines: 1\nAAAAB3Nza\nPrivate-Lines: 1\nAAAA",
                pw,
                "\nPrivate-MAC: ",
                ppk_mac,
            ),
            [pw, ppk_mac, "AAAAB3Nza"],
        ),
        (
            _join(
                "PuTTY-User-",
                "Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nAAAA",
                pw,
                "\nPrivate-MAC: ",
                ppk_mac,
                "\nafter: ok",
            ),
            [pw, ppk_mac],
        ),
        (
            _join("PuTTY-User-", "Key-File-2: ssh-rsa\nPrivate-Lines: 1\nAAAA", pw),
            [pw],
        ),
        (_join("MII", "C" * 48), ["MII", "CCCC"]),
        (_join("30820122", "0201", "ab" * 16), ["30820122"]),
        (_join("pass", "word: |\n  ", pw, "\n  ", user, "\nother: ok"), [pw, user]),
        (_join("sec", "ret: >-\n  ", pw, "\nother: ok"), [pw]),
        (
            _join("https://ex.com/a?otp=", pw, "&totp=112233&auth_code=", user, "&hmac=dead99&x_goog_sig=xsig99"),
            [pw, "112233", user, "dead99", "xsig99"],
        ),
        (_join("https://ex.com/p;jsessionid=", pw, "#access_token=", user), [pw, user]),
        (_join("https://ex.com/login?next=//evil.example/", pw, "&ok=1"), [pw, "evil.example"]),
        (_join("foo=//", user, ":", pw, "@evil.example/path"), [user, pw]),
        (_join("token=// [REDACTED]", pw), [pw]),
        (_join("token=// [REDACTED] ", pw), [pw]),
        (_join("token=[[REDACTED]]", pw), [pw]),
        (_join("token=[REDACTED]", pw), [pw]),
        (_join("token=[REDACTED] ", pw), [pw]),
        (_join("token= [REDACTED]", pw), [pw]),
        (_join("token = [REDACTED] ", pw), [pw]),
        (_join("token=[ REDACTED ]", pw), [pw]),
        (_join("https://example.com/a?token=[REDACTED]%20", pw), [pw]),
        (_join("Bea", "rer [REDACTED] ", pw), [pw]),
        (_join("app --tok", "en [REDACTED] ", pw), [pw]),
        (_join("got Bas", "ic ", tok_basic_b64, " failure"), [tok_basic_b64]),
        (_join("https://", user, ":", pw, "@host.example/p"), [user, pw]),
        (_join("https%3A%2F%2F", user, "%3A", pw, "%40host.example%2Fp"), [user, pw]),
        (_join("https%253A%252F%252F", user, "%253A", pw, "%2540host.example%252Fp"), [user, pw]),
        (_join("https:\\/\\/", user, ":", pw, "@host.example\\/p"), [user, pw]),
        (_join("x=\\/\\/", user, ":", pw, "@host.example\\/p"), [user, pw]),
        (_join("https://// [REDACTED]:", pw, "@host.example/p"), [pw]),
        (_join("https://[REDACTED] ", pw, "@example.com/a"), [pw]),
        (_join("https://", pw, " [REDACTED]@example.com/a"), [pw]),
        (_join("https://[REDACTED]@/", pw, "@example.com/a"), [pw]),
        (_join("https://[REDACTED]%40%2F", pw, "%40example.com/a"), [pw]),
        (_join("// [REDACTED]:", pw, "@example.com/a"), [pw]),
        (_join("// [REDACTED]", pw, "@example.com/a"), [pw]),
        (_join("// [REDACTED] ", pw, "@example.com/a"), [pw]),
        (_join("// [REDACTED] ", pw), [pw]),
        (_join("url=// [REDACTED]:", pw, "@example.com/a"), [pw]),
        (_join("url=// [REDACTED]", pw, "@example.com/a"), [pw]),
        (_join("url=// [REDACTED] ", pw, "@example.com/a"), [pw]),
        (_join("https:///:", pw, "@example.com/a"), [pw]),
        (_join("///:", pw, "@example.com/a"), [pw]),
        (_join("/:", pw, "@example.com/a"), [pw]),
        (_join(":", pw, "@example.com/a"), [pw]),
        (_join("https://", user, ":/", pw, "@example.com/a"), [user, pw]),
        (_join("https:///", pw, "@example.com/a"), [pw]),
        (_join("https:////", pw, "@example.com/a"), [pw]),
        (_join("https://", user, ":", pw, "/sub@example.com/a"), [user, pw]),
        (_join("https://", user, ":", pw, "/@example.com/a"), [user, pw]),
        (_join("https://:/", pw, "@example.com/a"), [pw]),
        (_join(user, ":/", pw, "@example.com"), [user, pw]),
        (_join("https://example.com//", pw, "@evil.com/a"), [pw]),
        (_join("@/", pw, "@example.com/a"), [pw]),
        (_join("https://@/", pw, "@example.com/a"), [pw]),
        (_join("[REDACTED]@/", pw, "@example.com/a"), [pw]),
        (_join(user, "@/", pw, "@example.com/a"), [user, pw]),
        (_join(pw, "@/example.com"), [pw]),
        (_join(user, ":", pw, "@/example.com"), [user, pw]),
        (_join(user, ":pass@/", pw, "@example.com"), [user, pw]),
        (_join("db=", user, ":", pw, "@db.internal:5432"), [user, pw]),
        (_join(user, "%3A", pw, "%40db.internal"), [user, pw]),
        (_join("app --tok", "en ", pw), [pw]),
        (_join("app --api-k", "ey=", pw), [pw]),
        (_join("app --pass", "word ", pw), [pw]),
        (_join("app --us", "er ", user, ":", pw), [user, pw]),
        (_join("app --proxy-us", "er ", user, ":", pw), [user, pw]),
        (_join("cu", "rl --oauth2-", "bearer ", pw, " https://ex.com"), [pw]),
        (_join("cu", "rl --oauth2-", "bearer=", pw, " https://ex.com"), [pw]),
        (_join("cu", "rl -", "u ", user, ":", pw, " https://ex.com"), [user, pw]),
        (_join("cu", "rl -sS -", "u ", user, " https://ex.com"), [user]),
        (_join("cu", "rl -", "U ", user, ":", pw, " https://ex.com"), [user, pw]),
        (tok_gh, [tok_gh]),
        (tok_aws, [tok_aws]),
        (tok_discord_24, [tok_discord_24]),
        (tok_discord_26_m, [tok_discord_26_m]),
        (tok_discord_26_o, [tok_discord_26_o]),
        (tok_discord_19, [tok_discord_19]),
        (tok_mfa, [tok_mfa]),
        (tok_jwt, [tok_jwt]),
        (_join("https://hooks.sl", "ack.com/ser", "vices/T01/B02/", pw), [pw]),
        (_join("https://dis", "cord.com/api/web", "hooks/123456789012345678/", wh_tok), [wh_tok]),
        (_join("https://dis", "cordapp.com/api/web", "hooks/123456789012345678/", wh_tok), [wh_tok]),
        (_join("https://canary.dis", "cord.com/api/v10/web", "hooks/123456789012345678/", wh_tok), [wh_tok]),
    ]

    for sample, forbidden in cases:
        once = mod._sanitize_diagnostic(sample)
        twice = mod._sanitize_diagnostic(once)
        assert once == twice, f"not idempotent: {once!r} vs {twice!r}"
        assert "[REDACTED]" in once, f"missing redaction marker for {sample!r} -> {once!r}"
        for needle in forbidden:
            assert needle not in once, f"leaked {needle!r} in {once!r}"


def test_sanitizer_redacts_bare_token_prefixes_without_extra_triggers():
    tok_gh_pat = _join("git", "hub_", "pat_", "11", "A" * 22, "_", "B" * 24)
    assert "." not in tok_gh_pat
    assert "gh" not in tok_gh_pat
    assert mod._sanitize_diagnostic(tok_gh_pat) == "[REDACTED]"
    assert mod._sanitize_diagnostic(f"val={tok_gh_pat}") == "val=[REDACTED]"

    bare_tokens = [
        tok_gh_pat,
        _join("ey", "J", "hbGciOiJIUzI1NiJ9", ".ey", "J", "zdWIiOiIxMjM0NTYifQ", ".sig", "12345678"),
        _join("xo", "xb-", "1234567890", "-", "a" * 12),
        _join("gh", "p_", "A" * 28),
        _join("AI", "za", "0" * 28),
        _join("ya", "29.", "0" * 28),
        _join("AK", "IA", "0123456789ABCDEF"),
        _join("AS", "IA", "0123456789ABCDEF"),
        _join("AG", "PA", "0123456789ABCDEF"),
        _join("AI", "DA", "0123456789ABCDEF"),
        _join("AR", "OA", "0123456789ABCDEF"),
        _join("AI", "PA", "0123456789ABCDEF"),
        _join("AN", "PA", "0123456789ABCDEF"),
        _join("AN", "VA", "0123456789ABCDEF"),
        _join("sk", "_li", "ve_", "A" * 20),
        _join("rk", "_te", "st_", "B" * 20),
        _join("pk", "_li", "ve_", "C" * 20),
        _join("sk", "-pr", "oj-", "D" * 24),
        _join("sk", "-an", "t-", "E" * 24),
        _join("sk", "-", "F" * 24),
        _join("gl", "pat-", "B" * 22),
        _join("S", "G.", "A" * 18, ".", "B" * 18),
        _join("np", "m_", "A" * 24),
        _join("py", "pi-", "A" * 24),
        _join("h", "f_", "A" * 24),
        _join("mf", "a.", "Q" * 24),
        _join("M", "a" * 18, ".Gh78_9.", "W" * 32),
        _join("1234", "5678", ":A", "A", "A" * 32),
        _join("ts", "key-", "auth-", "A" * 16),
        _join("lin", "_ap", "i_", "A" * 24),
        _join("dop", "_v", "1_", "a" * 64),
        _join("sb", "p_", "b" * 40),
    ]
    for tok in bare_tokens:
        once = mod._sanitize_diagnostic(tok)
        twice = mod._sanitize_diagnostic(once)
        assert once == "[REDACTED]", f"bare token leaked: {tok!r} -> {once!r}"
        assert twice == once


def test_sanitizer_cli_separator_tracking_across_commands():
    user = _join("ali", "ceU", "ser")
    pw = _join("s3cr", "3tP", "ass99")
    sample = _join("python -", "u script.py; cu", "rl -", "u ", user, " && python -", "u tool.py --tok", "en ", pw)
    once = mod._sanitize_diagnostic(sample)
    twice = mod._sanitize_diagnostic(once)
    assert once == twice
    assert "python -u script.py" in once
    assert "python -u tool.py" in once
    assert user not in once
    assert pw not in once


def test_sanitizer_redacts_double_encoded_uri_and_encoded_at_slash_smuggling():
    user = _join("ali", "ceU", "ser")
    pw = _join("s3cr", "3tP", "ass99")
    exact_cases = [
        (
            _join("https%253a", "%252f%252f", user, "%2540example.com"),
            _join("https%253a", "%252f%252f", "[REDACTED]", "%2540example.com"),
        ),
        (
            _join("HTTPS%253A", "%252F%252F", user, "%2540EXAMPLE.COM"),
            _join("HTTPS%253A", "%252F%252F", "[REDACTED]", "%2540EXAMPLE.COM"),
        ),
        (
            _join("%252f", "%252f", user, "%2540example.com"),
            _join("%252f", "%252f", "[REDACTED]", "%2540example.com"),
        ),
        (
            _join("https%3a", "%2f%2f", user, "%40example.com"),
            _join("https%3a", "%2f%2f", "[REDACTED]", "%40example.com"),
        ),
        (
            _join("https%253a", "%252f%252f", "[REDACTED]", "%2540%252f", pw, "%2540example.com"),
            _join("https%253a", "%252f%252f", "[REDACTED]", "%2540example.com"),
        ),
        (
            _join(user, "%40%2f", pw, "%40example.com"),
            _join("[REDACTED]", "%40example.com"),
        ),
        (
            _join("[REDACTED]", "%40%2f", pw, "%40example.com"),
            _join("[REDACTED]", "%40example.com"),
        ),
        (
            _join(user, "%2540%252f", pw, "%2540example.com"),
            _join("[REDACTED]", "%2540example.com"),
        ),
        (
            _join("[REDACTED]", "%2540%252f", pw, "%2540example.com"),
            _join("[REDACTED]", "%2540example.com"),
        ),
        (
            _join("%40%2f", pw, "%40example.com"),
            _join("[REDACTED]", "%40example.com"),
        ),
        (
            _join("%2540%252f", pw, "%2540example.com"),
            _join("[REDACTED]", "%2540example.com"),
        ),
        (
            _join(user, "@%2f", pw, "@example.com"),
            _join("[REDACTED]", "@example.com"),
        ),
        (
            _join(user, "%40/", pw, "@example.com"),
            _join("[REDACTED]", "@example.com"),
        ),
        (
            _join(user, "%40%2f/", pw, "@example.com"),
            _join("[REDACTED]", "@example.com"),
        ),
        (
            _join(user, "@", "/%2f", pw, "@example.com"),
            _join("[REDACTED]", "@example.com"),
        ),
        (
            _join(user, "%253a", pw, "/more%2540example.com"),
            _join("[REDACTED]", "%2540example.com"),
        ),
        (
            _join("mailto:", user, "%40example.com"),
            _join("mailto:", user, "%40example.com"),
        ),
    ]
    for sample, expected in exact_cases:
        once = mod._sanitize_diagnostic(sample)
        twice = mod._sanitize_diagnostic(once)
        assert once == expected, f"unexpected redaction for {sample!r}: {once!r} != {expected!r}"
        assert twice == once, f"not idempotent: {once!r} vs {twice!r}"


def test_sanitizer_linear_time_probes():
    cli_u_unit = _join("-", "u ")
    enc2_unit = _join("a", "%2540")
    enc1_unit = _join("a", "%40")
    probes = {
        "a_50k": "a" * 50000,
        "a_100k": "a" * 100000,
        "https_a_50k": "https://" + "a" * 50000,
        "https_ats_up_4k": "https://" + "@" * 4000 + "EXAMPLE.COM/path",
        "https_ats_up_8k": "https://" + "@" * 8000 + "EXAMPLE.COM/path",
        "https_uats_up_4k": "https://" + "U@" * 4000 + "EXAMPLE.COM/path",
        "https_uats_up_8k": "https://" + "U@" * 8000 + "EXAMPLE.COM/path",
        "http_ats_up_4k": "http://" + "@" * 4000 + "EXAMPLE.COM/path",
        "http_ats_up_8k": "http://" + "@" * 8000 + "EXAMPLE.COM/path",
        "http_uats_up_4k": "http://" + "U@" * 4000 + "EXAMPLE.COM/path",
        "http_uats_up_8k": "http://" + "U@" * 8000 + "EXAMPLE.COM/path",
        "enc2_https_bare_at_50k": _join("https%253A", "%252F%252F", enc2_unit * 8333, "example.com"),
        "enc2_https_bare_at_100k": _join("https%253A", "%252F%252F", enc2_unit * 16667, "example.com"),
        "enc2_lower_50k": _join("https%253a", "%252f%252f", enc2_unit * 8333, "example.com"),
        "enc2_lower_100k": _join("https%253a", "%252f%252f", enc2_unit * 16667, "example.com"),
        "bare_pct2540_25k": _join("x%253a", "y ", enc2_unit * 4166, "host"),
        "bare_pct2540_50k": _join("x%253a", "y ", enc2_unit * 8333, "host"),
        "bare_pct40_25k": _join("x%3a", "y ", enc1_unit * 6250, "host"),
        "bare_pct40_50k": _join("x%3a", "y ", enc1_unit * 12500, "host"),
        "auth_100k": "Authorization: " + "a" * 100000,
        "redacted_50k": "[REDACTED]" * 5000,
        "colon_at_50k": "a:b@" * 12500,
        "begin_50k": "-----BEGIN " * 5000,
        "ppk_50k": _join("PuTTY-User-", "Key-File-2: x\n\n") * 2000,
        "ansi_50k": "\x1b[31m" * 10000,
        "tok_eq_50k": "token=" + "a" * 50000,
        "yaml_blk_50k": "password: |\n" + "  secret\n" * 5000,
        "dbl_red_50k": "https://// [REDACTED]" * 2500,
        "50k_cli_u": cli_u_unit * 16667,
        "100k_cli_u": cli_u_unit * 33334,
        "bare_at_50k": "a@" * 25000,
        "red_brackets_50k": "[" * 25000 + "REDACTED" + "]" * 25000,
    }
    timings = {}
    for name, payload in probes.items():
        t0 = time.perf_counter()
        mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        timings[name] = elapsed
        assert elapsed < 0.06, f"{name} took {elapsed:.4f}s (>= 0.06s)"
    assert timings["100k_cli_u"] / max(timings["50k_cli_u"], 1e-6) < 3.0
    assert timings["enc2_https_bare_at_100k"] / max(timings["enc2_https_bare_at_50k"], 1e-6) < 3.0
    assert timings["enc2_lower_100k"] / max(timings["enc2_lower_50k"], 1e-6) < 3.0
    assert timings["bare_pct2540_50k"] / max(timings["bare_pct2540_25k"], 1e-6) < 3.0
    assert timings["bare_pct40_50k"] / max(timings["bare_pct40_25k"], 1e-6) < 3.0
