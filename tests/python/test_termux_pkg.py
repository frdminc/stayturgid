"""Hardening tests for ansible_collections/stayturgid/termux/plugins/modules/termux_pkg.py.

Note: shares basename with ansible_collections/stayturgid/termux/tests/unit/plugins/modules/test_termux_pkg.py.
pytest.ini sets testpaths=tests/python so default runs never collide; run both together with --import-mode=importlib.
"""

from __future__ import annotations

import errno
import json
import os
import select
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ansible_collections.stayturgid.termux.plugins.modules import termux_pkg as mod


def _join(*parts: str) -> str:
    """Assemble synthetic test fixtures from short fragments so scanners do not flag fake secrets."""
    return "".join(parts)


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


class _SubList(list):
    pass


def _run_module(mocker, args: dict, rc_map=None, check: bool = False):
    payload = dict(args)
    payload["_ansible_check_mode"] = check
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": payload})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    scripts: list[str] = []
    argvs: list[list[str]] = []

    def fake_run_command(self, cmd, *a, **kw):
        argvs.append(list(cmd))
        script = cmd[-1] if isinstance(cmd, (list, tuple)) else str(cmd)
        scripts.append(script)
        for needle, result in rc_map or []:
            if needle in script:
                return result
        return (0, "", "")

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)

    captured: dict = {}
    warnings: list[str] = []

    def fake_exit(self, **kw):
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        captured.update(kw, failed=True)
        raise SystemExit(1)

    def fake_warn(self, warning):
        warnings.append(warning)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.warn", fake_warn)

    with pytest.raises(SystemExit):
        mod.main()
    return captured, scripts, argvs, warnings


# ── Package name & list validation ───────────────────────────────────────────


@pytest.mark.parametrize(
    "pkg",
    ["a", "b", "et", "openssh", "abseil-cpp", "libstdc++6", "python3.12", "foo:aarch64", "termux-api"],
)
def test_validate_pkg_name_accepts_valid(pkg: str):
    assert mod._validate_pkg_name(pkg) == pkg


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "-y",
        "--purge",
        "-o",
        ".hidden",
        "+plus",
        "Foo",
        "bad_pkg",
        "foo;id",
        "foo$(id)",
        "foo`id`",
        "foo|bar",
        "foo&bar",
        "foo bar",
        "foo'bar",
        'foo"bar',
        "foo/bar",
        "../foo",
        "foo\n",
        "foo\x00bar",
        "foo\x1b[31m",
        "foo\u200bbar",
        "foo\ud800bar",
        "foo\u2028bar",
        "foo\u2029bar",
        "a" * 129,
        _SubStr("openssh"),
        b"openssh",
        123,
        True,
        None,
    ],
)
def test_validate_pkg_name_rejects_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_pkg_name(bad)


def test_pkg_list_exact_types_and_bounds():
    assert mod._pkg_list(None, None) == []
    assert mod._pkg_list(None, "openssh") == ["openssh"]
    assert mod._pkg_list(None, ["a", "b"]) == ["a", "b"]
    assert mod._pkg_list(None, ("openssh", "curl")) == ["openssh", "curl"]
    for bad in (
        _SubStr("openssh"),
        _SubList(["openssh"]),
        b"ab",
        {"openssh": 1},
        {"openssh"},
        123,
        True,
        ["pkg"] * (mod._MAX_PKG_COUNT + 1),
    ):
        with pytest.raises(ValueError):
            mod._pkg_list(None, bad)


# ── Path, HOME, timeout, and output-cap validation ───────────────────────────


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/data/data/com.termux/files/usr", "/data/data/com.termux/files/usr"),
        ("/data/data/com.termux/files/usr/", "/data/data/com.termux/files/usr"),
        ("/tmp/fake prefix", "/tmp/fake prefix"),
    ],
)
def test_validate_prefix_accepts_safe_absolute(raw: str, expected: str):
    assert mod._validate_prefix(raw) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "/",
        "relative/path",
        "/tmp/../etc",
        "/tmp/./usr",
        "/tmp/x;id",
        "/tmp/$(id)",
        "/tmp/x'y",
        '/tmp/x"y',
        "/tmp/x\ny",
        "/tmp/x\x00y",
        "/tmp/x\x1b[31m",
        "/tmp/x\u202e",
        "/tmp/x\ud800",
        "/tmp/x\u2028",
        "/tmp/x\u2029",
        "/" + "a" * mod._MAX_PATH_LEN,
        _SubStr("/tmp/usr"),
        b"/tmp/usr",
        None,
    ],
)
def test_validate_prefix_rejects_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_prefix(bad)


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "relative/home",
        "/tmp/../root",
        "/tmp/a\x00b",
        "/tmp/a\x1b[1m",
        "/tmp/a\nb",
        "/tmp/a\u200bb",
        "/tmp/a\ud800b",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        _SubStr("/tmp/home"),
        None,
        123,
    ],
)
def test_validate_home_rejects_invalid(bad_home):
    with pytest.raises(ValueError):
        mod._validate_home(bad_home)


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        0,
        -1,
        -0.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        3600.1,
        10**400,
        "5",
        None,
        _SubInt(5),
        _SubFloat(5.0),
    ],
)
def test_validate_timeout_rejects_invalid(bad_timeout):
    with pytest.raises(ValueError):
        mod._validate_timeout(bad_timeout)


def test_validate_timeout_accepts_valid():
    assert mod._validate_timeout(1) == 1.0
    assert mod._validate_timeout(0.25) == 0.25
    assert mod._validate_timeout(3600) == 3600.0


@pytest.mark.parametrize("bad_cap", [True, False, 0, -1, 1.5, "10", _SubInt(100), mod._HARD_MAX_OUTPUT_BYTES + 1])
def test_validate_max_output_rejects_invalid(bad_cap):
    with pytest.raises(ValueError):
        mod._validate_max_output(bad_cap)


# ── Env allowlist & subprocess runner ────────────────────────────────────────


def test_build_subprocess_env_allowlists_and_validates():
    src = {
        "HOME": "/tmp/user-home",
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LD_PRELOAD": "/data/data/com.termux/files/usr/lib/libtermux-exec.so",
        "TMPDIR": "/tmp/termux-tmp",
        "BASH_ENV": "/tmp/evil.sh",
        "IFS": "x",
        "PYTHONPATH": "/tmp/evil",
        "AWS_SECRET_ACCESS_KEY": _join("fake", "_", "aws", "_", "val"),
        "GH_TOKEN": _join("fake", "_", "gh", "_", "val"),
    }
    env = mod._build_subprocess_env("/data/data/com.termux/files/usr", src)
    assert env["HOME"] == "/tmp/user-home"
    assert env["DEBIAN_FRONTEND"] == "noninteractive"
    assert env["PATH"].startswith("/data/data/com.termux/files/usr/bin:")
    assert env["LD_PRELOAD"] == "/data/data/com.termux/files/usr/lib/libtermux-exec.so"
    for dropped in ("BASH_ENV", "IFS", "PYTHONPATH", "AWS_SECRET_ACCESS_KEY", "GH_TOKEN"):
        assert dropped not in env

    empty_seg_env = mod._build_subprocess_env("/tmp/usr", {"HOME": "/tmp/h", "PATH": ":/usr/bin::/bin:"})
    assert empty_seg_env["PATH"] == "/tmp/usr/bin:/usr/bin:/bin"

    with pytest.raises(ValueError):
        mod._build_subprocess_env("/tmp/usr", {})
    with pytest.raises(ValueError):
        mod._build_subprocess_env("/tmp/usr", {"HOME": "/tmp/../escape"})
    with pytest.raises(ValueError):
        mod._build_subprocess_env("/tmp/usr", {"HOME": "/tmp/h", "LD_PRELOAD": "/tmp/../bad.so"})
    with pytest.raises(ValueError):
        mod._build_subprocess_env("/tmp/usr", {"HOME": "/tmp/h", "TMPDIR": "relative"})
    with pytest.raises(ValueError):
        mod._build_subprocess_env("/tmp/usr", {"HOME": "/tmp/h", "LANG": "C\x00UTF-8"})
    for bad_path in ("relative/bin", "/usr/bin:.", "/usr/bin:./bin", "/usr/bin:/usr/../bin"):
        with pytest.raises(ValueError):
            mod._build_subprocess_env("/tmp/usr", {"HOME": "/tmp/h", "PATH": bad_path})


@pytest.mark.parametrize("bad_pid", [0, 1, -1, -50, True, False, "42", None, _SubInt(42)])
def test_stop_process_group_guards_pid(monkeypatch, bad_pid):
    called: list[tuple] = []
    monkeypatch.setattr(mod.os, "killpg", lambda pid, sig: called.append((pid, sig)))

    class FakeProc:
        pid = bad_pid
        killed = False

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            return 0

        def poll(self):
            return 0

    proc = FakeProc()
    assert mod._stop_process_group(cast(Any, proc)) is True
    assert called == []
    assert proc.killed is True


def test_stop_process_group_escalates_past_eperm(monkeypatch):
    signals: list[tuple[int, int]] = []

    class FakeProc:
        pid = 4242
        returncode: int | None = None

        def poll(self):
            if (4242, signal.SIGKILL) in signals:
                self.returncode = -signal.SIGKILL
            return self.returncode

        def kill(self):
            self.returncode = -signal.SIGKILL

        def wait(self, timeout=None):
            return self.returncode

    ticks = iter((0.0, 3.0, 3.0, 5.0))
    monkeypatch.setattr(mod, "time", SimpleNamespace(monotonic=ticks.__next__, sleep=lambda _s: None))

    def fake_killpg(pid, sig):
        signals.append((pid, sig))
        if sig == 0:
            raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(mod.os, "killpg", fake_killpg)
    assert mod._stop_process_group(cast(Any, FakeProc())) is True
    assert signals == [(4242, signal.SIGTERM), (4242, 0), (4242, signal.SIGKILL), (4242, 0)]


def test_run_bounded_command_timeout_reaps_sigterm_ignoring_child(tmp_path):
    env = mod._build_subprocess_env(str(tmp_path), {"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "")})
    script = (
        "import signal, time; "
        f"signal.signal(signal.SIGTERM, {int(signal.SIG_IGN)}); "
        "print('started', flush=True); time.sleep(30)"
    )
    t0 = time.monotonic()
    rc, out, err = mod._run_bounded_command([sys.executable, "-c", script], env=env, timeout=0.25)
    elapsed = time.monotonic() - t0
    assert rc == 124
    assert "started" in out
    assert "timed out" in err
    assert elapsed < 5.0


def test_run_bounded_command_caps_output_without_blocking(tmp_path):
    env = mod._build_subprocess_env(str(tmp_path), {"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "")})
    script = "import sys; sys.stdout.write('A' * 200000); sys.stderr.write('B' * 200000)"
    rc, out, err = mod._run_bounded_command(
        [sys.executable, "-c", script],
        env=env,
        timeout=5.0,
        max_output_bytes=4096,
    )
    assert rc == 0
    assert "stdout truncated" in out
    assert "stderr truncated" in err
    assert out.count("A") <= 4096
    assert err.count("B") <= 4096


def test_run_bounded_command_real_killpg_reap(tmp_path):
    script = (
        "import signal, time; "
        f"signal.signal(signal.SIGTERM, {int(signal.SIG_IGN)}); "
        "print('ready', flush=True); time.sleep(60)"
    )
    with subprocess.Popen(
        [sys.executable, "-c", script],
        start_new_session=True,
        stdout=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            assert proc.stdout is not None
            assert select.select([proc.stdout], [], [], 5)[0]
            assert proc.stdout.readline() == "ready\n"
            assert mod._stop_process_group(proc) is True
            assert proc.returncode == -signal.SIGKILL
        finally:
            if proc.returncode is None:
                proc.kill()
                proc.wait(timeout=5)


def test_run_bounded_command_validates_argv(tmp_path):
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"}
    for bad_argv in (
        [],
        "echo hi",
        ["relative/bin"],
        ["-flag"],
        ["/bin/sh;id"],
        ["/bin/echo", "a\x00b"],
        ["/bin/echo", _SubStr("ok")],
    ):
        with pytest.raises(ValueError):
            mod._run_bounded_command(cast(Any, bad_argv), env=env, timeout=1.0)


# ── _setting_up & _shell & main() contracts ──────────────────────────────────


def test_setting_up_dedupes_caps_and_sanitizes():
    lines = ["Setting up pkg%d (1.%d) ..." % (i, i) for i in range(250)]
    lines.insert(0, "Setting up openssh (10.2p1-1) ...")
    lines.insert(1, "Setting up openssh (10.2p1-1) ...")
    lines.append("Setting up broken (1.0\nnextline)")
    res = mod._setting_up("\n".join(lines))
    assert len(res) == 200
    assert res[0] == "openssh 10.2p1-1"
    assert res[1] == "pkg0 1.0"
    assert mod._setting_up(None) == []
    with pytest.raises(ValueError):
        mod._setting_up(_SubStr("Setting up a (1.0)"))


def test_shell_quotes_prefix_with_spaces(mocker, tmp_path):
    prefix = tmp_path / "dir with space"
    mod_stub = SimpleNamespace(
        params={"_termux_prefix": str(prefix), "force_confold": True},
        run_command=lambda cmd, **kw: (0, cmd[-1], ""),
    )
    rc, out, _err = mod._shell(mod_stub, "pkg update")
    assert rc == 0
    assert ("'%s/bin'" % prefix) in out
    assert '"$PATH"' in out


def test_shell_sanitizes_before_truncating_mocked_output(tmp_path):
    secret_prefix = _join("gh", "p_", "0123456789")
    secret_suffix = _join("abcdefghij", "KLMNOPQRST")
    secret = secret_prefix + secret_suffix
    mod_stub = SimpleNamespace(
        params={"_termux_prefix": str(tmp_path), "force_confold": True},
        run_command=lambda cmd, **kw: (1, "x" * 10 + " " + secret + " " + "z" * 20, "y" * 10 + " " + secret),
    )
    rc, out, err = mod._shell(mod_stub, "pkg update", max_output_bytes=22)
    assert rc == 1
    assert secret_prefix not in out
    assert secret_prefix not in err
    assert "ghp_" not in out
    assert "ghp_" not in err
    assert "[REDACTED]" in out
    assert "[REDACTED]" in err
    assert "stdout truncated" in out


def test_main_rejects_bad_args_before_running_commands(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/valid-home")
    for args in (
        {"name": ["-y"]},
        {"name": ["openssh;id"]},
        {"name": ["openssh"], "_termux_prefix": "/tmp/../bad"},
        {"name": ["openssh"], "_termux_prefix": "/tmp/x;id"},
    ):
        res, scripts, _argvs, _warns = _run_module(mocker, args)
        assert res["failed"] is True
        assert scripts == []
        assert res["upgraded_packages"] == []
        assert res["index_update_failed"] is False


def test_main_rejects_bad_home(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/../bad")
    res, scripts, _argvs, _warns = _run_module(mocker, {"name": ["foo"]})
    assert res["failed"] is True
    assert scripts == []


def test_main_check_mode_absent_latest_and_sanitized_failure(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/valid-home")
    secret_tok = _join("gh", "p_", "AbCdEf1234567890", "ZyXwVu987654")
    res, scripts, _argvs, warns = _run_module(
        mocker,
        {"name": ["foo"], "state": "present", "update_cache": True, "upgrade": True},
        rc_map=[
            ("dpkg-query", (1, "", "")),
            ("pkg update", (100, "", "Authorization: Bearer " + secret_tok)),
            ("full-upgrade", (0, "0 upgraded", "")),
            ("pkg install", (1, "err token=" + secret_tok, "E: fail " + secret_tok)),
        ],
    )
    assert res["failed"] is True
    assert res["index_update_failed"] is True
    assert res["upgraded_packages"] == []
    assert warns and "cached package indexes" in warns[0]
    assert secret_tok not in res["stdout"]
    assert secret_tok not in res["stderr"]
    assert "[REDACTED]" in res["stdout"]
    assert any("dpkg-query -W -f='${Status}' -- foo " in s for s in scripts)

    res2, scripts2, _a2, _w2 = _run_module(
        mocker,
        {"name": ["foo"], "state": "absent", "update_cache": False, "upgrade": False},
        rc_map=[("dpkg-query", (0, "install ok installed", ""))],
        check=True,
    )
    assert res2["failed"] is False and res2["changed"] is True
    assert not any("pkg uninstall" in s for s in scripts2)

    res3, scripts3, _a3, _w3 = _run_module(
        mocker,
        {"name": ["foo"], "state": "absent", "update_cache": False, "upgrade": False},
        rc_map=[("dpkg-query", (0, "install ok installed", "")), ("pkg uninstall", (0, "", ""))],
    )
    assert res3["failed"] is False and res3["changed"] is True
    assert any("pkg uninstall -y foo" in s for s in scripts3)

    res4, scripts4, _a4, _w4 = _run_module(
        mocker,
        {"name": ["foo"], "state": "latest", "update_cache": False, "upgrade": False},
        rc_map=[("dpkg-query", (0, "install ok installed", "")), ("pkg install", (0, "ok", ""))],
    )
    assert res4["failed"] is False and res4["changed"] is True
    assert any("pkg install -y foo" in s for s in scripts4)


# ── Complete Day-1 O(N) diagnostic sanitizer suite ───────────────────────────


def _sanitizer_vectors() -> list[tuple[str, str, str]]:
    """Return (name, raw_input, forbidden_secret_substring) across core and extra classes."""
    tok = _join("S3c", "Ret", "Tok", "987654", "XyZ")
    pw = _join("P@", "ssW0", "rd!", "42xy")
    pem = _join(
        "-----BEG", "IN RSA PRI", "VATE KEY-----\nMII", "EowIBAAK", "CAQEA\n-----E", "ND RSA PRI", "VATE KEY-----"
    )
    pem_unterm = _join("-----BEG", "IN OPENSSH PRI", "VATE KEY-----\nb3Bl", "bnNo", "LWtl")
    ghp = _join("gh", "p_", "0123456789", "abcdefghij", "KLMNOPQRST")
    ghpat = _join("github", "_pat_", "11AAAA22", "bbbb33CCCC", "44dddd55EE")
    sk_proj = _join("sk-", "proj-", "AbCdEfGh", "12345678", "IjKlMnOp")
    sk_ant = _join("sk-", "ant-", "api03-Ab", "CdEf1234", "567890Xy")
    sk_live = _join("sk_", "live_", "51AaBbCc", "DdEeFf11", "22334455")
    xai = _join("xai", "-", "12345678", "abcdefgh", "IJKLMNOP")
    glpat = _join("gl", "pat-", "AbCdEfGh", "12345678", "90XyZwVu")
    ya29 = _join("ya", "29.", "a0AfH6SM", "BxYz1234", "567890ab")
    hf = _join("h", "f_", "AbCdEfGh", "IjKlMnOp", "QrStUvWx")
    npm = _join("np", "m_", "AbCdEfGh", "12345678", "IjKlMnOp")
    disc = _join("M", "TIzNDU2Nzg5MDEyMzQ1Njc4OTAxMg", ".", "AbCdEf", ".", "0123456789abcdefghijklmnopq")
    disc_p1_26_o = _join("O", "TIzNDU2Nzg5MDEyMzQ1Njc4O", ".", "AbCdEf", ".", "0123456789abcdefghijklmnopq")
    disc_p1_19 = _join("M", "TIzNDU2Nzg5MDEyMzQ1", ".", "AbCdEf", ".", "0123456789abcdefghijklmnopq")
    xoxb = _join("xo", "xb-", "12345678", "9012-abc", "defghijk")
    akia = _join("AK", "IA", "IOSFODNN", "7EXAMPL", "E")
    asia = _join("AS", "IA", "Q2W3E4R5", "T6Y7U8I", "9")
    jwt = _join("eyJhbGciOi", "JIUzI1NiJ9", ".", "eyJzdWIiOi", "IxMjM0NTY3", ".", "SflKxwRJSM", "eKKF2QT4fw")
    slack = _join("https://hooks.slack.com/ser", "vices/T000", "00001/B00", "000002/XyZ", "123456789")
    sigv4 = _join(
        "AWS4-HMAC-",
        "SHA256 Credential=",
        akia,
        "/20261221/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=",
        "abcdef01",
        "23456789",
    )
    hawk_val = _join('Hawk id="', tok, '", ts="1353832234", nonce="n1", mac="', pw, '"')
    basic_b64 = _join("dXNl", "cjpw", "YXNz", "d29y", "ZA==")
    basic_mixed = _join("AbCd", "EfGh", "IjKl")
    basic_digit = _join("AAAA", "BBBB", "1234")
    return [
        ("ansi_csi", "\x1b[31merr " + tok + "\x1b[0m", "\x1b"),
        ("ansi_osc", "\x1b]0;title\x07ok", "\x1b"),
        ("ansi_dcs", "\x1bP1$r\x1b\\ok", "\x1b"),
        ("c1_ctrl", "\x9b31merr\u200b\u202e\ud800\u2028\u2029", "\x9b"),
        ("pem_block", "oops\n" + pem + "\nend", _join("MII", "EowIBAAK")),
        ("pem_unterm", "oops\n" + pem_unterm, _join("b3Bl", "bnNo")),
        ("hdr_bearer", "Authorization: Bearer " + tok, tok),
        ("hdr_basic", "Authorization: Basic " + basic_b64, basic_b64),
        ("basic_mixed", "Basic " + basic_mixed, basic_mixed),
        ("basic_digit", "Basic " + basic_digit, basic_digit),
        ("hdr_digest", 'Authorization: Digest username="alice", response="' + tok + '"', tok),
        ("hdr_hawk", "Authorization: " + hawk_val, tok),
        ("st_hawk", hawk_val, tok),
        ("hdr_custom", "Authorization: MyCustomScheme " + tok, tok),
        ("auth_quoted", 'Authorization: "Bearer ' + tok + '"', tok),
        ("auth_json_esc", '{\\"authorization\\": \\"Bearer ' + tok + '\\"}', tok),
        ("hdr_cookie", "Cookie: session=" + tok + "; pref=dark", tok),
        ("hdr_set_cookie", "Set-Cookie: sid=" + tok + "; HttpOnly", tok),
        ("hdr_x_api_key", "X-API-Key: " + tok, tok),
        ("hdr_api_key_sp", "API Key: " + tok, tok),
        ("hdr_x_api_key_sp", "X-API Key: " + tok, tok),
        ("hdr_api_key_json_sp", '{"api-key" : "' + tok + '"}', tok),
        ("hdr_api_key_sp_json", '{"API Key": "' + tok + '"}', tok),
        ("hdr_x_auth_token", "X-Auth-Token: " + tok, tok),
        ("hdr_private_token", "private-token: " + tok, tok),
        ("hdr_amz_sec", "x-amz-security-token: " + tok, tok),
        ("standalone_sigv4", sigv4, akia),
        ("yaml_secret", "secret: " + tok, tok),
        ("yaml_pw", "password: " + pw, pw),
        ("json_token", '{"token": "' + tok + '"}', tok),
        ("json_apikey", '{"api_key": "' + tok + '"}', tok),
        ("json_pw", '{"password": "' + pw + '"}', pw),
        ("q_key", "https://example.com/api?key=" + tok + "&v=1", tok),
        ("q_code", "https://example.com/cb?code=" + tok, tok),
        ("q_code_num", "https://example.com/cb?code=123", "123"),
        ("exit_code_smug", "exit code=0 token=" + tok, tok),
        ("uri_q_auth_code", "https://example.com/cb?auth_code=" + tok + "&ok=1", tok),
        ("uri_q_auth_code_dash", "https://example.com/cb?auth-code=" + tok, tok),
        ("uri_q_auth_code_pct", "https://example.com/go?next=https%3A%2F%2Fapp%2F%3Fauth_code%3D" + tok, tok),
        ("uri_q_hmac", "https://example.com/hook?hmac=" + tok + "&v=1", tok),
        ("uri_q_hmac_sig", "https://example.com/hook?hmac_signature=" + tok, tok),
        ("uri_q_hmac_pct", "https://example.com/go?next=https%3A%2F%2Fapp%2F%3Fhmac%3D" + tok, tok),
        ("uri_q_hub_sig", "https://example.com/hook?x-hub-signature-256=" + tok, tok),
        ("uri_q_sig", "https://example.com/obj?sig=" + tok + "&exp=99", tok),
        ("q_next_pct1", "https://example.com/go?next=https%3A%2F%2Fapp%2F%3Ftoken%3D" + tok, tok),
        ("q_next_pct2", "https://example.com/go?next=https%253A%252F%252Fapp%252F%253Ftoken%253D" + tok, tok),
        ("bare_q_enc_1", "token%3D" + tok + "%26x%3D1", tok),
        ("bare_q_acc_pct", "access%5Ftoken%3D" + tok, tok),
        ("uri_user_only_at", "https://" + tok + "@example.com/path", tok),
        ("slash_only_pw", "https://alice/" + tok + "@example.com/repo", tok),
        ("empty_user_slash_pw", "https:///" + tok + "@example.com/repo", tok),
        ("slash_in_pw", "https://alice:ab/" + tok + "@example.com/repo", tok),
        ("at_slash_bare", "https://alice:" + tok + "@/path", tok),
        ("bare_u_p_host", "alice:" + tok + "@db.internal:5432", tok),
        ("uri_proto_rel", "//alice:" + tok + "@example.com/path", tok),
        ("enc_uri_pct1", "https%3A%2F%2Falice%3A" + tok + "%40example.com%2F", tok),
        ("enc_uri_pct2", "https%253A%252F%252Falice%253A" + tok + "%2540example.com%252F", tok),
        ("matrix_jsess", "https://example.com/app;jsessionid=" + tok + "?ok=1", tok),
        ("bare_pct23", "https://alice:ab%23" + tok + "@example.com/", tok),
        ("bare_pct2523", "https://alice:ab%2523" + tok + "@example.com/", tok),
        ("bare_pct23_q", "https://example.com/%23access_token%3D" + tok, tok),
        ("eq_dbl_slash_uri", "next=//alice:" + tok + "@example.com/", tok),
        ("eq_dbl_slash_enc", "next=%2F%2Falice%3A" + tok + "%40example.com/", tok),
        ("eq_dbl_slash_val", "token=//" + tok, tok),
        ("pfx_ghp", "err " + ghp, ghp),
        ("pfx_ghpat", "err " + ghpat, ghpat),
        ("pfx_sk_proj", "err " + sk_proj, sk_proj),
        ("pfx_sk_ant", "err " + sk_ant, sk_ant),
        ("st_sk_live", "err " + sk_live, sk_live),
        ("pfx_xai", "err " + xai, xai),
        ("pfx_glpat", "err " + glpat, glpat),
        ("pfx_ya29", "err " + ya29, ya29),
        ("pfx_hf", "err " + hf, hf),
        ("pfx_npm", "err " + npm, npm),
        ("pfx_discord", "err " + disc, disc),
        ("pfx_discord_p1_26_o", "err " + disc_p1_26_o, disc_p1_26_o),
        ("pfx_discord_p1_19", "err " + disc_p1_19, disc_p1_19),
        ("pfx_xoxb", "err " + xoxb, xoxb),
        ("pfx_akia", "err " + akia, akia),
        ("pfx_asia", "err " + asia, asia),
        ("jwt_tok", "jwt=" + jwt, jwt),
        ("slk_hook_st", "hook " + slack, _join("T000", "00001")),
        ("cli_token_flag", "cmd --token " + tok, tok),
        ("cli_token_eq", "cmd --token=" + tok, tok),
        ("cli_api_key_flag", "cmd --api-key " + tok, tok),
        ("cli_api_key_eq", "cmd --api-key=" + tok, tok),
        ("cli_password_flag", "cmd --password " + pw, pw),
        ("cli_u_pw", _join("curl", " -u ", "alice", ":", tok, " https://example.com"), tok),
        ("bearer_dquote_tok", 'Bearer "' + tok + '"', tok),
        ("bearer_nl_folded", "Bearer\n  " + tok, tok),
        ("red_smug_auth", "Authorization: [REDACTED] " + tok, tok),
        ("red_smug_bearer", "Bearer [REDACTED]" + tok, tok),
        ("red_smug_uri", "https://[REDACTED]:" + tok + "@example.com", tok),
        ("red_smug_at_slash", "https://[REDACTED]/" + tok + "@example.com", tok),
        ("red_smug_q", "https://example.com/?token=[REDACTED]" + tok, tok),
        ("red_smug_kv", "password: [REDACTED]" + tok, tok),
        ("dbl_slash_red_sp", "//[REDACTED] " + tok + "@example.com", tok),
        ("dbl_slash_lead_sp_red", "// [REDACTED] " + tok + "@example.com", tok),
        ("dbl_brack_tok", "[[REDACTED]]" + tok, tok),
        ("dbl_brack_kv", "token: [[REDACTED]]" + tok, tok),
        ("obs_fold_auth", "Authorization:\n  Bearer " + tok + "\n  extra" + tok + "\nHost: ok", tok),
        ("obs_fold_cookie", "Cookie: a=1;\n  b=" + tok + "\nAccept: */*", tok),
        ("multiline_hdr", "Host: ok\nX-Auth-Token: " + tok + "\nX-End: 1", tok),
        ("crlf_hdr", "Authorization: Bearer " + tok + "\r\nCookie: sid=" + pw + "\r\nHost: ok", tok),
    ]


@pytest.mark.parametrize(("name", "raw", "forbidden"), _sanitizer_vectors())
def test_sanitizer_redacts_and_is_idempotent(name: str, raw: str, forbidden: str):
    once = mod._sanitize_diagnostic(raw, max_len=None)
    twice = mod._sanitize_diagnostic(once, max_len=None)
    assert forbidden not in once, f"{name} leaked secret: {once!r}"
    assert once == twice, f"{name} not idempotent:\n  1={once!r}\n  2={twice!r}"


def test_sanitizer_preserves_benign_inputs():
    benign = [
        ("git_ssh", "git@github.com:org/repo.git"),
        ("ssh_git_uri", "ssh://git@github.com/org/repo.git"),
        ("https_clean", "https://packages-cf.termux.dev/apt/termux-main"),
        ("https_profile_at", "https://example.com/@alice/post"),
        ("https_redacted_at", "https://[REDACTED]@example.com/path"),
        ("exit_code", "exit code=0 status=ok"),
        ("return_code", "return code=127"),
        ("apt_setting_up", "Setting up openssh (10.2p1-1) ..."),
        ("upper_redacted", "Authorization: [REDACTED]"),
        ("standalone_redacted", "error: [REDACTED] occurred"),
        ("email", "Contact: ops@example.com"),
        ("cli_benign", "ssh -p 8022 host && sudo -u nobody id"),
        ("hdr_benign", "Content-Type: application/json\nHost: example.com"),
        ("basic_prose", "Basic check passed for packages"),
        ("basic_lower", "Basic authentication failed"),
        ("basic_upper_only", "Basic AAAAAAAAAA"),
    ]
    for label, text in benign:
        assert mod._sanitize_diagnostic(text, max_len=None) == text, label

    tok = _join("S3c", "Ret", "Tok", "987654", "XyZ")
    assert mod._sanitize_diagnostic('{"api-key" : "' + tok + '"}', max_len=None) == '{"api-key" : "[REDACTED]"}'
    assert mod._sanitize_diagnostic("https://" + tok + "@example.com/path", max_len=None) == (
        "https://[REDACTED]@example.com/path"
    )
    assert mod._sanitize_diagnostic("exit code=0&token=" + tok, max_len=None) == "exit code=0&token=[REDACTED]"


def test_sanitizer_linear_time_on_large_probes():
    probes = [
        ("raw_a_100k", "a" * 100_000),
        ("uri_colon_50k", "https://" + "u:" * 50_000 + "@h"),
        ("uri_slash_50k", "https://" + "u/" * 50_000 + "@h"),
        ("proto_rel_50k", "//" + "u:" * 50_000 + "@h"),
        ("pct1_uri_100k", "https%3A%2F%2F" + "u%3A" * 25_000 + "%40h"),
        ("pct2_uri_100k", "https%253A%252F%252F" + "u%253A" * 16_000 + "%2540h"),
        ("query_tok_100k", "?token=" + "a" * 100_000),
        ("query_pairs_100k", "?" + "k=v&" * 25_000),
        ("eq_slash_100k", "=" + "/" * 100_000),
        ("colon_50k", "foo:" * 25_000),
        ("auth_sp_50k", "Authorization: " + " " * 50_000 + "x"),
        ("bearer_100k", "Authorization: Bearer " + "a" * 100_000),
        ("bearer_nl_50k", "Bearer\n" + " \n" * 25_000 + "tok"),
        ("basic_upper_8k", "Basic " + "A" * 8_000),
        ("basic_upper_50k", "Basic " + "A" * 50_000),
        ("basic_upper_100k", "Basic " + "A" * 100_000),
        ("basic_lower_50k", "Basic " + "a" * 50_000),
        ("basic_lower_100k", "Basic " + "a" * 100_000),
        ("basic_repeat_8k", "Basic " * 8_000),
        ("api_sp_50k", "api " * 12_500 + "key:"),
        ("x_sp_api_50k", "x " * 12_500 + "api key:"),
        ("pct23_100k", "%23" * 33_000),
        ("pct2523_100k", "%2523" * 20_000),
        ("ansi_csi_60k", "\x1b[" + "1;" * 30_000 + "m"),
        ("ansi_osc_100k", "\x1b]0;" + "a" * 100_000),
        ("pem_unterm_100k", _join("-----BEG", "IN PRIVATE KEY-----\n") + "A" * 100_000),
        ("redacted_100k", "[REDACTED]" * 10_000),
        ("dbl_brack_100k", "[[" + "a" * 100_000),
        ("query_key_pairs_100k", "?" + "key=1&" * 16_000),
        ("pct2_eq_100k", "https%253A%252F%252Fh%252F%253F" + "k%253Dv%2526" * 8_000),
        ("pct1_tok_100k", "?token=" + "a%20" * 33_000),
        ("uri_many_at_100k", "https://" + "a@" * 50_000),
        ("uri_many_colon_noat", "https://" + "u:" * 50_000),
        ("long_id_eq_tok_100k", "a" * 100_000 + "=1&token=x"),
    ]
    for label, payload in probes:
        t0 = time.perf_counter()
        mod._sanitize_diagnostic(payload, max_len=None)
        elapsed = time.perf_counter() - t0
        limit = 0.04 if label.startswith("basic_") else 0.06
        assert elapsed < limit, f"{label} took {elapsed:.4f}s (limit {limit:.2f}s)"
