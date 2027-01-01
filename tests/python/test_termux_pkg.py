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


def test_stop_process_group_skips_own_pgrp(monkeypatch):
    called: list[tuple] = []
    monkeypatch.setattr(mod.os, "killpg", lambda pid, sig: called.append((pid, sig)))
    own_pgrp = os.getpgrp()

    class FakeProc:
        pid = own_pgrp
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
    target_pid = 4242 if os.getpgrp() != 4242 else 4243

    class FakeProc:
        pid = target_pid
        returncode: int | None = None

        def poll(self):
            if (target_pid, signal.SIGKILL) in signals:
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
    assert signals == [(target_pid, signal.SIGTERM), (target_pid, 0), (target_pid, signal.SIGKILL), (target_pid, 0)]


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


def test_run_bounded_command_withholds_oversized_and_sanitizes_in_cap(tmp_path):
    env = mod._build_subprocess_env(str(tmp_path), {"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "")})
    pat = _join("gh", "p_", "1111111111", "2222222222", "3333333333")
    script = (
        "import sys; "
        f"val = {pat!r}; "
        "sys.stdout.write('A' * 40 + ' https://alice:' + 'S' * 5000 + '@example.com'); "
        "sys.stderr.write('B' * 10 + ' ' + val)"
    )
    rc, out, err = mod._run_bounded_command(
        [sys.executable, "-c", script],
        env=env,
        timeout=5.0,
        max_output_bytes=128,
    )
    assert rc == 0
    assert out == "[stdout truncated: output exceeded 128 bytes]"
    assert "alice" not in out and "SSSS" not in out
    assert "ghp_" not in err and "1111111111" not in err
    assert "[REDACTED]" in err
    assert "stderr truncated" not in err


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
    pat_prefix = _join("gh", "p_", "1111111111")
    pat_suffix = _join("2222222222", "3333333333")
    pat = pat_prefix + pat_suffix
    mod_stub = SimpleNamespace(
        params={"_termux_prefix": str(tmp_path), "force_confold": True},
        run_command=lambda cmd, **kw: (1, "x" * 10 + " " + pat + " " + "z" * 20, "y" * 10 + " " + pat),
    )
    rc, out, err = mod._shell(mod_stub, "pkg update", max_output_bytes=22)
    assert rc == 1
    assert pat_prefix not in out
    assert pat_prefix not in err
    assert "ghp_" not in out
    assert "ghp_" not in err
    assert "[REDACTED]" in out
    assert "[REDACTED]" in err
    assert "stdout truncated" in out

    # Atomic [REDACTED] boundary: cap slicing through [REDACTED] never emits a partial tag.
    _rc2, out2, _err2 = mod._shell(mod_stub, "pkg update", max_output_bytes=15)
    assert out2 == "xxxxxxxxxx \n...[stdout truncated]"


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
    pat = _join("gh", "p_", "1111111111", "2222222222", "3333333333")
    res, scripts, _argvs, warns = _run_module(
        mocker,
        {"name": ["foo"], "state": "present", "update_cache": True, "upgrade": True},
        rc_map=[
            ("dpkg-query", (1, "", "")),
            ("pkg update", (100, "", "Authorization: Bearer " + pat)),
            ("full-upgrade", (0, "0 upgraded", "")),
            ("pkg install", (1, "err token=" + pat, "E: fail " + pat)),
        ],
    )
    assert res["failed"] is True
    assert res["index_update_failed"] is True
    assert res["upgraded_packages"] == []
    assert warns and "cached package indexes" in warns[0]
    assert pat not in res["stdout"]
    assert pat not in res["stderr"]
    assert "[REDACTED]" in res["stdout"]
    assert any("dpkg-query -W -f='${Status}' -- foo" in s for s in scripts)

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


def test_main_preserves_multiline_setting_up_after_sanitization(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/valid-home")
    upgrade_out = (
        "\x1b[32mReading package lists...\x1b[0m\r\n"
        "2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\r\n"
        "Setting up libcurl (8.17.0) ...\r\n"
        "Setting up openssh (10.2p1-1) ...\r\n"
    )
    res, _scripts, _argvs, _warns = _run_module(
        mocker,
        {"name": [], "update_cache": False, "upgrade": True},
        rc_map=[("full-upgrade", (0, upgrade_out, ""))],
    )
    assert res["failed"] is False
    assert res["changed"] is True
    assert res["upgraded_packages"] == ["libcurl 8.17.0", "openssh 10.2p1-1"]


# ── Shared diag_redact delegation & smoke tests ──────────────────────────────


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch):
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._REDACTED == diag_redact.REDACTED

    calls: list[tuple[Any, int | None, bool]] = []
    real_sanitize = diag_redact.sanitize_diagnostic

    def _spy(value: Any, *, max_len: int | None = 512, max_bytes: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return real_sanitize(value, max_len=max_len, max_bytes=max_bytes, single_line=single_line)

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    pat = _join("gh", "p_", "1111111111", "2222222222", "3333333333")
    out = mod._sanitize_diagnostic("err " + pat, max_len=64, single_line=True)
    assert pat not in out and "[REDACTED]" in out
    assert calls == [("err " + pat, 64, True)]

    # Safe coercion for bytes/bytearray/memoryview (valid & released)/None/hostile __str__.
    assert "[REDACTED]" in mod._sanitize_diagnostic(pat.encode("utf-8"))
    assert "[REDACTED]" in mod._sanitize_diagnostic(bytearray(pat.encode("utf-8")))
    assert "[REDACTED]" in mod._sanitize_diagnostic(memoryview(pat.encode("utf-8")))
    released = memoryview(b"abc")
    released.release()
    assert mod._sanitize_diagnostic(released) == "<unprintable>"
    assert mod._sanitize_diagnostic(None) == ""

    class _Hostile:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert mod._sanitize_diagnostic(_Hostile()) == "<unprintable>"


def test_cut_atomic_redacted_never_splits_marker():
    assert mod._cut_atomic_redacted("hello", 0) == ""
    assert mod._cut_atomic_redacted("hello", -1) == ""
    assert mod._cut_atomic_redacted("hello", 10) == "hello"
    sample = "prefix [REDACTED] suffix"
    for cut in range(len("prefix ") + 1, len("prefix [REDACTED]")):
        assert mod._cut_atomic_redacted(sample, cut) == "prefix "
    assert mod._cut_atomic_redacted(sample, len("prefix [REDACTED]")) == "prefix [REDACTED]"


def test_sanitize_diagnostic_module_smoke_and_idempotency():
    val = _join("example", "_cred_", "000111222")
    pem = _join(
        "-----BEG", "IN RSA PRI", "VATE KEY-----\nAAAA", "BBBBCCCC", "DDDD\n-----E", "ND RSA PRI", "VATE KEY-----"
    )
    pub_pem = _join("-----BEG", "IN PUB", "LIC KEY-----\nAAAAB3Nza\n-----E", "ND PUB", "LIC KEY-----")
    ghp = _join("gh", "p_", "1111111111", "2222222222", "3333333333")
    jwt = _join("eyJ", "aaaaaaaaaa", ".", "eyJ", "bbbbbbbbbb", ".", "cccccccccc")
    slack = _join("https://hooks.slack.com/ser", "vices/T000", "00001/B00", "000002/aaaa", "bbbbcccc")

    cases = [
        ("\x1b[31merr\x1b[0m\x9b32mok\u202e\u200b\ud800", "\x1b"),
        ("oops\n" + pem + "\nend", "BBBBCCCC"),
        ("Authorization: Bearer " + val, val),
        ("Cookie: sid=" + val + "; pref=dark", val),
        ("X-API-Key: " + val, val),
        ('{"api_key": "' + val + '", "ok": true}', val),
        ("https://alice:" + val + "@example.com/repo", val),
        ("cmd --token=" + val, val),
        (_join("curl", " -u ", "alice", ":", val, " https://example.com"), val),
        ("err " + ghp, ghp),
        ("jwt=" + jwt, jwt),
        ("hook " + slack, "T00000001"),
    ]
    for raw, forbidden in cases:
        once = mod._sanitize_diagnostic(raw, max_len=None)
        twice = mod._sanitize_diagnostic(once, max_len=None)
        assert forbidden not in once, f"leaked {forbidden!r} in {once!r}"
        assert once == twice, f"not idempotent: {once!r} != {twice!r}"

    assert mod._sanitize_diagnostic(pub_pem, max_len=None) == pub_pem

    for benign in (
        "git@github.com:org/repo.git",
        "https://packages-cf.termux.dev/apt/termux-main",
        "https://example.com/@alice/post",
        "mailto:alice@example.com",
        "Setting up openssh (10.2p1-1) ...",
        "exit code=0 status=ok",
        "Authorization: [REDACTED]",
        "error: [REDACTED] occurred",
    ):
        assert mod._sanitize_diagnostic(benign, max_len=None) == benign
        assert mod._sanitize_diagnostic(mod._sanitize_diagnostic(benign, max_len=None), max_len=None) == benign


def test_sanitizer_linear_time_smoke():
    probes = {
        "50k_alpha": "a" * 50_000,
        "50k_uri_colon": "https://" + ("u:" * 25_000) + "@h",
        "50k_basic": "Basic " + ("a" * 50_000),
        "50k_json_esc": '"' + (r"\"" * 25_000) + '"',
        "50k_query": "?" + ("k=v&" * 12_500),
        "50k_ansi": "\x1b[" + ("1;" * 25_000) + "m",
    }
    for label, payload in probes.items():
        t0 = time.perf_counter()
        once = mod._sanitize_diagnostic(payload, max_len=None)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, f"{label} took {elapsed:.4f}s (>= 0.5s)"
        assert mod._sanitize_diagnostic(once, max_len=None) == once, f"{label} not idempotent"


@pytest.mark.parametrize(
    "rc,out,err,expected",
    [
        (0, "install ok installed", "", True),
        (0, "hold ok installed", "", True),
        (0, "deinstall ok config-files", "", False),
        (0, "unknown ok not-installed", "", False),
        (1, "", "not found", False),
        (2, "", "fatal", None),
        (124, "install ok installed", "timeout", None),
        (127, "", "failed", None),
        (1, "partial", "", None),
        (0, "", "", None),
        (0, "[stdout truncated: output exceeded 10 bytes]", "", None),
        (1, "", "[stderr truncated: output exceeded 10 bytes]", None),
        (0, "install reinstreq installed", "", None),
        (0, "install ok half-configured", "", None),
    ],
)
def test_installed_distinguishes_absence_from_uncertainty(mocker, rc, out, err, expected):
    shell = mocker.patch.object(mod, "_shell", return_value=(rc, out, err))
    if expected is None:
        with pytest.raises(ValueError, match="package state query"):
            mod._installed(None, "foo")
    else:
        assert mod._installed(None, "foo") is expected
    assert shell.call_args.args[1] == "dpkg-query -W -f='${Status}' -- foo"


@pytest.mark.parametrize("state", ["present", "latest", "absent"])
@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("unknown_pkg", ["foo", "bar"])
def test_unknown_initial_package_state_prevents_all_mutation(mocker, monkeypatch, state, check, unknown_pkg):
    monkeypatch.setenv("HOME", "/tmp/valid-home")
    res, scripts, _argvs, _warns = _run_module(
        mocker,
        {"name": ["foo", "bar"], "state": state},
        rc_map=[("-- " + unknown_pkg, (124, "", "timeout")), ("dpkg-query", (0, "install ok installed", ""))],
        check=check,
    )
    assert res["failed"] is True
    assert "package state query failed" in res["msg"]
    assert scripts and all("dpkg-query" in s for s in scripts)


@pytest.mark.parametrize("failure", ["selector", "read"])
def test_bounded_runner_cleans_up_on_setup_or_read_error(mocker, failure):
    stdout, stderr = mocker.Mock(), mocker.Mock()
    stdout.fileno.return_value = 10
    stderr.fileno.return_value = 11
    proc = mocker.Mock(stdout=stdout, stderr=stderr)
    mocker.patch.object(mod.subprocess, "Popen", return_value=proc)
    stop = mocker.patch.object(mod, "_stop_process_group")
    if failure == "selector":
        mocker.patch.object(mod.selectors, "DefaultSelector", side_effect=OSError("selector setup failed"))
        expected = "selector setup failed"
    else:
        selector = mocker.Mock()
        selector.get_map.return_value = {10: True}
        selector.select.return_value = [(SimpleNamespace(data="stdout", fd=10, fileobj=stdout), 1)]
        mocker.patch.object(mod.selectors, "DefaultSelector", return_value=selector)
        mocker.patch.object(mod.os, "set_blocking")
        mocker.patch.object(mod.os, "read", side_effect=OSError(errno.EIO, "read error detail"))
        expected = "termux command output read failed"
    with pytest.raises(OSError, match=expected):
        mod._run_bounded_command([sys.executable, "-V"], env={}, timeout=2.0)
    stop.assert_called_once_with(proc)
    stdout.close.assert_called_once()
    stderr.close.assert_called_once()
    if failure == "read":
        selector.close.assert_called_once()


def test_post_upgrade_uncertain_package_state_prevents_individual_install(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/valid-home")
    query = mocker.patch.object(mod, "_installed", side_effect=[True, ValueError("package state query failed")])
    res, scripts, _argvs, _warns = _run_module(
        mocker,
        {"name": ["foo"], "state": "latest", "update_cache": False, "upgrade": True},
        rc_map=[("full-upgrade", (0, "0 upgraded", ""))],
    )
    assert res["failed"] is True
    assert query.call_count == 2
    assert any("full-upgrade" in s for s in scripts)
    assert not any("pkg install" in s or "pkg uninstall" in s for s in scripts)


@pytest.mark.parametrize("names", [["foo", "foo"], ["foo", "bar"]])
def test_absent_rechecks_after_removal_and_skips_now_absent_target(mocker, monkeypatch, names):
    monkeypatch.setenv("HOME", "/tmp/valid-home")
    query = mocker.patch.object(mod, "_installed", side_effect=[True, True, False])
    res, scripts, _argvs, _warns = _run_module(
        mocker, {"name": names, "state": "absent", "update_cache": False, "upgrade": False}
    )
    assert res["failed"] is False and res["changed"] is True
    assert query.call_count == 3
    assert sum("pkg uninstall" in s for s in scripts) == 1


def test_absent_recheck_failure_stops_later_removals(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/valid-home")
    query = mocker.patch.object(mod, "_installed", side_effect=[True, True, ValueError("package state query failed")])
    res, scripts, _argvs, _warns = _run_module(
        mocker, {"name": ["foo", "bar"], "state": "absent", "update_cache": False, "upgrade": False}
    )
    assert res["failed"] is True and res["changed"] is True
    assert query.call_count == 3
    assert sum("pkg uninstall" in s for s in scripts) == 1
    assert not any("pkg uninstall -y bar" in s for s in scripts)


def test_absent_check_mode_uses_preflight_only(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/valid-home")
    query = mocker.patch.object(mod, "_installed", side_effect=[True, True])
    res, scripts, _argvs, _warns = _run_module(
        mocker, {"name": ["foo", "bar"], "state": "absent", "update_cache": False, "upgrade": False}, check=True
    )
    assert res["failed"] is False and res["changed"] is True
    assert query.call_count == 2
    assert not any("pkg uninstall" in s for s in scripts)


def test_standard_proxy_environment_exact_case_and_no_extra_keys():
    src = {
        "HOME": "/tmp/h",
        "HTTP_PROXY": "http://upper.example:8080",
        "https_proxy": "https://user:p%40ss@lower.example:8443",
        "NO_PROXY": "localhost,.example,10.0.0.0/8,[::1]",
        "ALL_PROXY": "http://ignored.example",
        "PROXY_COMMAND": "ignored",
    }
    env = mod._build_subprocess_env("/tmp/usr", src)
    for key in ("HTTP_PROXY", "https_proxy", "NO_PROXY"):
        assert env[key] == src[key]
    assert "http_proxy" not in env
    assert "ALL_PROXY" not in env
    assert "PROXY_COMMAND" not in env
    assert (
        mod._diagnostic_output("diagnostic " + src["https_proxy"], env)
        == "[command output withheld with proxy configuration]"
    )


@pytest.mark.parametrize(
    "key,value",
    [
        ("http_proxy", "not a URL"),
        ("https_proxy", "http://example:65536"),
        ("HTTP_PROXY", "http://example\r\n"),
        ("HTTPS_PROXY", "http://"),
        ("NO_PROXY", "http://example"),
        ("no_proxy", "example\nother"),
        ("http_proxy", "http://example/path"),
    ],
)
def test_invalid_proxy_fails_closed_without_value(key, value):
    with pytest.raises(ValueError, match="invalid proxy environment variable") as exc:
        mod._build_subprocess_env("/tmp/usr", {"HOME": "/tmp/h", key: value})
    assert value not in str(exc.value)


def test_proxy_is_validated_before_commands(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    monkeypatch.setenv("http_proxy", "malformed")
    result, scripts, _, _ = _run_module(mocker, {"name": ["foo"]})
    assert result["failed"] and not scripts
    assert "malformed" not in result["msg"]


def test_index_timeout_never_continues(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    result, scripts, _, _ = _run_module(
        mocker,
        {"name": ["foo"]},
        rc_map=[("dpkg-query", (1, "", "")), ("pkg update", (124, "", "timeout"))],
    )
    assert result["failed"] and result["changed"] and result["mutation_outcome_uncertain"]
    assert result["index_update_failed"]
    assert not any("full-upgrade" in s or "pkg install" in s for s in scripts)


@pytest.mark.parametrize("status", ["unpacked", "half-configured", "triggers-awaited", "triggers-pending"])
def test_known_partial_state_check_mode_repair(mocker, monkeypatch, status):
    monkeypatch.setenv("HOME", "/tmp/h")
    result, scripts, _, _ = _run_module(
        mocker,
        {"name": ["foo"], "state": "present"},
        check=True,
        rc_map=[("dpkg-query", (0, "install ok " + status, ""))],
    )
    assert result["changed"] and not result["failed"]
    assert result["would_install"] == ["foo"]
    assert all("dpkg-query" in s for s in scripts)


def test_repair_requires_strict_postquery(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    result, scripts, _, _ = _run_module(
        mocker,
        {"name": ["foo"], "upgrade": False, "update_cache": False},
        rc_map=[("dpkg-query", (0, "install ok half-configured", "")), ("pkg install", (0, "", ""))],
    )
    assert result["failed"] and result["changed"] and result["mutation_outcome_uncertain"]
    assert sum("dpkg-query" in s for s in scripts) == 2


def test_transaction_timeout_max(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    result, scripts, _, _ = _run_module(mocker, {"name": ["foo"], "transaction_timeout": 3601})
    assert result["failed"] and not scripts


def test_truncated_output_sets_structural_state(tmp_path):
    state: dict[str, bool] = {}
    code = "print('x' * 10000)"
    rc, _, _ = mod._run_bounded_command(
        [sys.executable, "-c", code], env={}, timeout=3, max_output_bytes=20, output_state=state
    )
    assert rc == 0 and state == {"stdout_truncated": True, "stderr_truncated": False}


def test_failure_tail_keeps_end_and_redaction():
    fake = _join("gh", "p_", "1111111111", "2222222222", "3333333333")
    value = mod._failure_tail("a" * (mod._MAX_DIAG_LEN * 2) + " Authorization: Bearer " + fake + "\nFINAL")
    assert value.endswith("\nFINAL") and fake not in value and "[REDACTED]" in value
    assert len(value) <= mod._MAX_DIAG_LEN


def test_successful_upgrade_uses_structured_truncation_not_marker(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    result, _, _, _ = _run_module(
        mocker,
        {"name": [], "update_cache": False},
        rc_map=[("full-upgrade", (0, "x" * (mod._MAX_OUTPUT_BYTES + 1), ""))],
    )
    assert result["changed"] and result["telemetry_incomplete"]
    assert not result["failed"] and result["upgraded_packages"] == []


def test_successful_install_reports_prior_change_after_later_failure(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    result, _, _, _ = _run_module(
        mocker,
        {"name": ["foo"], "upgrade": False},
        rc_map=[("dpkg-query", (1, "", "")), ("pkg update", (0, "Fetched", "")), ("pkg install", (1, "", ""))],
    )
    assert result["failed"] and result["changed"] and result["mutation_outcome_uncertain"]


def test_repair_success_requeries_normal_state(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    query = mocker.patch.object(
        mod,
        "_installed",
        side_effect=lambda _module, pkg, **kwargs: (
            (kwargs["repair"].add(pkg) or False) if kwargs.get("repair") is not None else True
        ),
    )
    result, scripts, _, _ = _run_module(mocker, {"name": ["foo"], "upgrade": False, "update_cache": False})
    assert result["changed"] and not result["failed"]
    assert query.call_count == 2 and any("pkg install" in s for s in scripts)


def test_proxy_does_not_corrupt_semantic_status(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    monkeypatch.setenv("NO_PROXY", "installed")
    result, scripts, _, _ = _run_module(
        mocker,
        {"name": ["foo"], "upgrade": False, "update_cache": False},
        rc_map=[("dpkg-query", (0, "install ok installed", ""))],
    )
    assert not result["failed"] and not result["changed"]
    assert all("dpkg-query" in item for item in scripts)


def test_proxy_preserves_changed_and_withholds_arbitrary_telemetry(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    monkeypatch.setenv("NO_PROXY", "Fetched,libfoo")
    result, _, _, _ = _run_module(
        mocker,
        {"name": [], "update_cache": True},
        rc_map=[("pkg update", (0, "Fetched", "")), ("full-upgrade", (0, "Setting up libfoo (1.0)", ""))],
    )
    assert not result["failed"] and result["changed"]
    assert result["telemetry_incomplete"] and result["upgraded_packages"] == []


def test_proxy_failure_withholds_normalized_or_partial_values(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    monkeypatch.setenv("https_proxy", "https://dummy-user:p%40ss@example.test")
    result, _, _, _ = _run_module(
        mocker,
        {"name": ["foo"], "update_cache": False, "upgrade": False},
        rc_map=[("dpkg-query", (1, "", "")), ("pkg install", (1, "dummy-user", "p@ss example.test"))],
    )
    assert result["failed"]
    assert result["stdout"] == result["stderr"] == "[command output withheld with proxy configuration]"


@pytest.mark.parametrize("url", ["http://host..", "http://user:p%ZZ@host", "http://user@other@host"])
def test_ambiguous_proxy_urls_fail_closed(url):
    with pytest.raises(ValueError, match="invalid proxy environment variable"):
        mod._validate_proxy_value("http_proxy", url)


@pytest.mark.parametrize("which", ["pkg update", "full-upgrade", "pkg uninstall", "pkg install"])
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
@pytest.mark.parametrize("rc", [0, 1])
def test_every_mutation_path_tracks_output_truncation(mocker, monkeypatch, which, stream, rc):
    monkeypatch.setenv("HOME", "/tmp/h")
    args = {"name": ["foo"], "update_cache": which == "pkg update", "upgrade": which == "full-upgrade"}
    if which == "pkg uninstall":
        args["state"] = "absent"
    big = "x" * (mod._MAX_OUTPUT_BYTES + 1)
    result, _, _, _ = _run_module(
        mocker,
        args,
        rc_map=[
            ("dpkg-query", (1, "", "") if which == "pkg install" else (0, "install ok installed", "")),
            (which, (rc, big if stream == "stdout" else "", big if stream == "stderr" else "")),
        ],
    )
    assert result["changed"] and result["telemetry_incomplete"]
    if rc:
        assert result["mutation_outcome_uncertain"]


@pytest.mark.parametrize("eof", [True, False])
def test_deadline_final_drain_requires_eof(mocker, eof):
    pipe = mocker.Mock()
    pipe.fileno.return_value = 10
    proc = mocker.Mock(stdout=pipe, stderr=None, returncode=0)
    proc.poll.return_value = 0
    mocker.patch.object(mod.subprocess, "Popen", return_value=proc)
    mocker.patch.object(mod.os, "set_blocking")
    key = SimpleNamespace(data="stdout", fd=10, fileobj=pipe)
    registered = {}
    selector = mocker.Mock()
    selector.register.side_effect = lambda *args, **kwargs: registered.update({10: key})
    selector.unregister.side_effect = lambda _pipe: registered.pop(10)
    selector.get_map.side_effect = lambda: registered
    selector.select.return_value = [(key, 1)]
    mocker.patch.object(mod.selectors, "DefaultSelector", return_value=selector)
    mocker.patch.object(mod.time, "monotonic", side_effect=[0.0, 0.1, 0.5, 1.1])
    mocker.patch.object(mod.os, "read", side_effect=[b"first", b"" if eof else BlockingIOError()])
    stop = mocker.patch.object(mod, "_stop_process_group")
    rc, out, _ = mod._run_bounded_command([sys.executable, "-V"], env={}, timeout=1)
    assert out == "first"
    assert rc == (0 if eof else 124)
    assert stop.call_count == (0 if eof else 1)


@pytest.fixture(autouse=True)
def _isolate_proxy_environment(monkeypatch):
    for key in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(key, raising=False)


def test_deadline_does_not_drain_when_leader_not_observed_exited(mocker):
    pipe = mocker.Mock()
    pipe.fileno.return_value = 10
    proc = mocker.Mock(stdout=pipe, stderr=None, returncode=None)
    proc.poll.return_value = None
    mocker.patch.object(mod.subprocess, "Popen", return_value=proc)
    mocker.patch.object(mod.os, "set_blocking")
    key = SimpleNamespace(data="stdout", fd=10, fileobj=pipe)
    selector = mocker.Mock()
    selector.get_map.return_value = {10: key}
    selector.select.return_value = [(key, 1)]
    mocker.patch.object(mod.selectors, "DefaultSelector", return_value=selector)
    mocker.patch.object(mod.time, "monotonic", side_effect=[0.0, 0.1, 1.1])
    read = mocker.patch.object(mod.os, "read", return_value=b"first")
    stop = mocker.patch.object(mod, "_stop_process_group")
    rc, out, _ = mod._run_bounded_command([sys.executable, "-V"], env={}, timeout=1)
    assert rc == 124 and out == "first"
    read.assert_called_once()
    stop.assert_called_once_with(proc)


def test_bounded_runner_tracks_both_streams_independently():
    state: dict[str, bool] = {}
    rc, out, err = mod._run_bounded_command(
        [sys.executable, "-c", "import sys; print('x' * 1000); print('y' * 1000, file=sys.stderr)"],
        env={},
        timeout=3,
        max_output_bytes=25,
        output_state=state,
    )
    assert rc == 0
    assert state == {"stdout_truncated": True, "stderr_truncated": True}
    assert "stdout truncated" in out and "stderr truncated" in err


@pytest.mark.parametrize("entry", ["..example.test", "...example.test"])
def test_malformed_bypass_leading_dots_fail_closed(entry):
    with pytest.raises(ValueError, match="invalid proxy environment variable"):
        mod._validate_proxy_value("no_proxy", entry)


@pytest.mark.parametrize("entry", [".example.test", "*", "10.0.0.0/8"])
def test_valid_bypass_entries_preserve_spelling(entry):
    assert mod._validate_proxy_value("NO_PROXY", entry) == entry


def test_upgrade_truncated_output_keeps_bounded_setup_summary(mocker, monkeypatch):
    monkeypatch.setenv("HOME", "/tmp/h")
    output = "Setting up first (1.0) ...\n" + "x" * (mod._MAX_OUTPUT_BYTES + 1) + "\nSetting up second (2.0) ...\n"
    result, _, _, _ = _run_module(
        mocker, {"name": [], "update_cache": False}, rc_map=[("full-upgrade", (0, output, ""))]
    )
    assert result["changed"] and result["telemetry_incomplete"]
    assert result["upgraded_packages"] == ["first 1.0", "second 2.0"]


def test_setup_summary_bounds_fragmented_lines_and_deduplication(monkeypatch):
    monkeypatch.setattr(mod, "_MAX_UPGRADED", 2)
    summary = mod._SetupSummary(withhold=False)
    summary.feed(b"Setting up first (1.")
    summary.feed(b"0) ...\nSetting up first (1.0) ...\n")
    summary.feed(b"x" * mod._SETUP_LINE_MAX_BYTES)
    summary.feed(b"Setting up false (1.0) ...\nSetting up second (2.0) ...\nSetting up third (3.0) ...\n")
    state: dict[str, Any] = {}
    summary.finish(state, complete=True)
    assert state["setup_entries"] == ["first 1.0", "second 2.0"]
    assert state["had_setup"] and state["setup_incomplete"]
    assert not summary.line and len(summary.seen) == 2


def test_setup_summary_never_stores_proxy_fields():
    summary = mod._SetupSummary(withhold=True)
    summary.feed(b"Setting up arbitrary (1.0) ...\n")
    state: dict[str, Any] = {}
    summary.finish(state, complete=True)
    assert state["had_setup"] and state["setup_incomplete"]
    assert state["setup_entries"] == [] and not summary.seen


def test_real_runner_keeps_setup_summary_after_stdout_cap():
    state: dict[str, Any] = {"collect_setup": True}
    output: dict[str, bool] = {}
    code = "print('Setting up first (1.0) ...'); print('x' * 4097); print('Setting up second (2.0) ...')"
    rc, out, _ = mod._run_bounded_command(
        [sys.executable, "-c", code],
        env={},
        timeout=3,
        max_output_bytes=16,
        output_state=output,
        machine_state=state,
    )
    assert rc == 0 and output["stdout_truncated"]
    assert "stdout truncated" in out
    assert state["setup_entries"] == ["first 1.0", "second 2.0"]
    assert state["setup_incomplete"]
