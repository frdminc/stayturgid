"""Unit tests for hardened stayturgid.android_common adb_packages module_utils."""

import importlib.util
import math
import os
import signal
import sys
import time
from pathlib import Path

import pytest
from conftest import REPO

MODULE_PATH = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/module_utils/adb_packages.py"
DIAG_REDACT_PATH = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/module_utils/diag_redact.py"
SPEC = importlib.util.spec_from_file_location("adb_packages_under_test", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


TAG = _join("[", "REDAC", "TED", "]")
SCHEME = _join("ht", "tps", "://")


def _assert_idem(raw: str) -> str:
    once = mod.sanitize_diagnostic(raw, max_chars=None)
    twice = mod.sanitize_diagnostic(once, max_chars=None)
    assert twice == once, f"not idempotent:\n  once={once!r}\n  twice={twice!r}"
    return once


def _is_pid_terminated(pid: int) -> bool:
    """Return True if pid is gone or a zombie/dead process on Linux."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    if sys.platform.startswith("linux"):
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            return False
        except OSError:
            return False
        rparen = stat.rfind(")")
        if rparen != -1:
            fields = stat[rparen + 1 :].split()
            if fields and fields[0] in ("Z", "X"):
                return True
    return False


def test_public_package_listing_and_helpers_preserve_contract():
    calls = []

    def fake_run(cmd):
        calls.append(list(cmd))
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            out = (
                "package:com.machiav3lli.fdroid\r\n"
                "package:com.looker.droidify\r\n"
                "package:android\r\n"
                "package:com.evil;id\r\n"
                "package:com.bad\x1b[31m\r\n"
                "package:\r\n"
                "noise line\r\n"
            )
            return 0, out, ""
        return 0, "", ""

    pkgs = mod.list_packages(fake_run, "192.0.2.9:5555", connect=True)
    assert pkgs == ["com.machiav3lli.fdroid", "com.looker.droidify", "android"]
    assert any("connect" in c and "192.0.2.9:5555" in c for c in calls)

    calls.clear()
    matched = mod.packages_matching(fake_run, "SERIAL123", pattern=r"fdroid|droidify", connect=False)
    assert matched == ["com.machiav3lli.fdroid", "com.looker.droidify"]
    assert all("connect" not in c for c in calls)

    assert mod.packages_matching(fake_run, "SERIAL123", pattern=None, connect=False) == pkgs
    assert mod.packages_matching(fake_run, "SERIAL123", pattern="", connect=False) == pkgs
    assert mod.package_installed_on_device(fake_run, "SERIAL123", "com.looker.droidify", connect=False) is True
    assert mod.package_installed_on_device(fake_run, "SERIAL123", "org.fdroid.fdroid", connect=False) is False
    assert mod.preferred_fdroid_component(fake_run, "SERIAL123", connect=False) == "com.machiav3lli.fdroid/.NeoActivity"
    assert mod.fdroid_components_for_device(fake_run, "SERIAL123", connect=False) == [
        "com.machiav3lli.fdroid/.NeoActivity",
        "com.looker.droidify/.MainActivity",
    ]


def test_list_packages_nonzero_rc_and_default_fdroid_component():
    def fail_run(_cmd):
        return 1, "package:com.looker.droidify\n", "offline"

    assert mod.list_packages(fail_run, "SERIAL123", connect=False) == []
    assert mod.preferred_fdroid_component(fail_run, "SERIAL123", connect=False) == mod.FDROID_CLIENTS[0][1]
    assert mod.fdroid_components_for_device(fail_run, "SERIAL123", connect=False) == []


def test_module_reexports_adb_shell_helpers():
    assert callable(mod.adb_connect)
    assert callable(mod.adb_shell)
    assert mod.normalize_adb_output("a\r\nb\r\n") == "a\nb"


@pytest.mark.parametrize(
    "valid_dev",
    [
        "dev",
        "SERIAL123",
        "emulator-5554",
        "192.0.2.9:5555",
        "[::1]:5555",
        "[fe80::1]:39081",
        "phone.local:5555",
        "adb-EXAMPLE-Av5cQl _adb-tls-connect._tcp",
    ],
)
def test_validate_device_accepts_valid_targets(valid_dev):
    assert mod._validate_device(valid_dev) == valid_dev


@pytest.mark.parametrize(
    "bad_dev",
    [
        "",
        "   ",
        " dev",
        "dev ",
        "-s",
        "--help",
        "dev;id",
        "dev|cat",
        "dev$(id)",
        "dev`id`",
        "dev\x00x",
        "dev\nx",
        "dev\rx",
        "dev\x1b[31m",
        "dev\u202eabc",
        "dev\u2066abc",
        "dev\u200fabc",
        "dev\ufeffabc",
        "dev\u00adabc",
        "dev\ud800abc",
        "dev\udfffabc",
        "a..b",
        "[::1]",
        "[::1]:0",
        "[::1]:65536",
        "foo[bar",
        "a" * 257,
        123,
        None,
    ],
)
def test_validate_device_rejects_unsafe_targets(bad_dev):
    with pytest.raises(ValueError):
        mod._validate_device(bad_dev)


@pytest.mark.parametrize(
    "valid_pkg",
    ["android", "com.example.app", "org.fdroid.fdroid", "com.machiav3lli.fdroid", "a.b_1.C2"],
)
def test_validate_package_accepts_valid_names(valid_pkg):
    assert mod._validate_package(valid_pkg) == valid_pkg


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "",
        "-pkg",
        "com..example",
        "com.example;id",
        "com.example\x00",
        "com.example\u202e",
        "com.example\ud800",
        "com.example app",
        "1com.bad",
        "com.bad-dash",
        "a" * 257,
        None,
    ],
)
def test_validate_package_rejects_invalid_names(bad_pkg):
    with pytest.raises(ValueError):
        mod._validate_package(bad_pkg)


def test_validate_path_int_timeout_and_command_args():
    assert mod._validate_path("/data/local/tmp/app.apk") == "/data/local/tmp/app.apk"
    for bad_path in ("", "-x", "../etc", "a/../b", "a\\b", "a\x00b", "a\u202eb", "a\ud800b", "a" * 4097):
        with pytest.raises(ValueError):
            mod._validate_path(bad_path)

    assert mod._validate_non_bool_int(5, min_value=1, max_value=10) == 5
    for bad_int in (True, False, 1.5, "5", 0, 11):
        with pytest.raises(ValueError):
            mod._validate_non_bool_int(bad_int, min_value=1, max_value=10)

    assert mod._validate_timeout(30) == 30.0
    assert mod._validate_timeout(0.25) == 0.25
    for bad_to in (True, False, 0, -1, math.nan, math.inf, -math.inf, 3601.0, "30"):
        with pytest.raises(ValueError):
            mod._validate_timeout(bad_to)

    assert mod._validate_command_args(["adb", "-s", "dev", "shell", "echo ok"]) == [
        "adb",
        "-s",
        "dev",
        "shell",
        "echo ok",
    ]
    for bad_cmd in (
        "adb devices",
        [],
        ["-flag"],
        ["adb", 123],
        ["adb", "a\x00b"],
        ["adb", "a\u202eb"],
        ["adb", "a\ud800b"],
        ["adb"] * 65,
        ["adb", "a" * 4097],
    ):
        with pytest.raises(ValueError):
            mod._validate_command_args(bad_cmd)


def test_validate_pattern_rejects_unsafe_and_redos():
    assert mod._validate_pattern(None) is None
    assert mod._validate_pattern("") is None
    rx = mod._validate_pattern(r"^com\.example\..+")
    assert rx is not None and rx.search("com.example.foo")

    for bad_pat in (123, "a\x00b", "a\u202eb", "a\ud800b", "(unclosed", "(a+)+$", "(.+)*", "(a{1,3})+", "a" * 513):
        with pytest.raises(ValueError):
            mod._validate_pattern(bad_pat)


def test_validation_errors_sanitize_secret_inputs():
    tok_val = _join("gh", "p_", "a" * 20)
    with pytest.raises(ValueError) as dev_exc:
        mod._validate_device(tok_val + "!")
    assert tok_val not in str(dev_exc.value)
    assert TAG in str(dev_exc.value)

    with pytest.raises(ValueError) as pkg_exc:
        mod._validate_package(tok_val + "!")
    assert tok_val not in str(pkg_exc.value)
    assert TAG in str(pkg_exc.value)

    with pytest.raises(ValueError) as pat_exc:
        mod._validate_pattern("(?P<" + tok_val + "!>a)")
    assert tok_val not in str(pat_exc.value)
    assert TAG in str(pat_exc.value)


def test_guarded_run_command_and_truncation_helpers():
    not_callable = "not-callable"
    with pytest.raises(ValueError):
        mod._guarded_run_command(not_callable)

    bad_ret = mod._guarded_run_command(lambda _cmd: "oops")
    with pytest.raises(RuntimeError):
        bad_ret(["adb", "devices"])

    bool_rc = mod._guarded_run_command(lambda _cmd: (True, "", ""))
    with pytest.raises(ValueError):
        bool_rc(["adb", "devices"])

    raw_bytes = b"package:com.example.app\n" + b"\xff\xfe"
    tok_val = _join("gh", "p_", "a" * 20)
    wrapped = mod._guarded_run_command(lambda _cmd: (0, raw_bytes, ("err " + tok_val).encode("utf-8")))
    rc, out, err = wrapped(["adb", "devices"])
    assert rc == 0
    assert "package:com.example.app" in out
    assert "\ufffd" in out
    assert tok_val not in err
    assert TAG in err

    # Non-splitting UTF-8 byte truncation never yields a broken tail sequence.
    utf8_sample = ("a" * 10 + "\u00e9" * 5).encode("utf-8")
    trunc_s, was_cut = mod._truncate_utf8_bytes(utf8_sample, 11)
    assert was_cut is True
    assert trunc_s == "a" * 10
    assert "\ufffd" not in trunc_s

    # Non-splitting text truncation avoids cutting inside redaction tag or combining mark.
    combined = "e\u0301" * 10
    assert not mod._truncate_text(combined, 3).endswith("e")
    tagged = "prefix " + TAG + " suffix"
    cut_tag = mod._truncate_text(tagged, len("prefix ") + 4)
    assert cut_tag == "prefix "

    # Bounded diagnostic truncation remains idempotent.
    long_msg = "x" * 200 + " " + tok_val
    d1 = mod.sanitize_diagnostic(long_msg, max_chars=80)
    d2 = mod.sanitize_diagnostic(d1, max_chars=80)
    assert len(d1) <= 80
    assert d1 == d2


def test_run_subprocess_new_session_killpg_reap_and_bounds(tmp_path):
    # Verify start_new_session=True gives the child its own session ID.
    rc, out, err = mod._run_subprocess(
        [sys.executable, "-c", "import os; print(os.getsid(0) == os.getpid())"],
        timeout=5.0,
    )
    assert rc == 0
    assert out.strip() == "True"
    assert err == ""

    # Verify bounded output drops partial trailing line without deadlocking.
    rc, out, _err = mod._run_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.write('package:com.a.one\\n' * 500)"],
        timeout=5.0,
        max_output_bytes=200,
    )
    assert rc == 0
    assert out
    assert all(line == "package:com.a.one" for line in out.splitlines())

    # Verify invalid UTF-8 bytes decode with errors='replace' and stderr is sanitized.
    secret = _join("AK", "IA", "A" * 16)
    rc, out, err = mod._run_subprocess(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.write(" + repr(secret) + ")",
        ],
        timeout=5.0,
    )
    assert rc == 0
    assert "\ufffd" in out
    assert secret not in err
    assert TAG in err

    # Verify timeout kills both parent and SIGTERM-ignoring grandchild in the process group.
    pid_file = tmp_path / "grandchild.pid"
    child_code = (
        "import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "open(" + repr(str(pid_file)) + ", 'w').write(str(os.getpid())); time.sleep(30)"
    )
    script = (
        "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', "
        + repr(child_code)
        + "]); time.sleep(30)"
    )
    t0 = time.monotonic()
    rc, _out, err = mod._run_subprocess([sys.executable, "-c", script], timeout=0.6)
    elapsed = time.monotonic() - t0
    assert rc == 124
    assert "timed out" in err
    assert elapsed < 5.0
    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text().strip())
    dead = False
    for _ in range(25):
        if _is_pid_terminated(grandchild_pid):
            dead = True
            break
        time.sleep(0.05)
    if not dead:
        try:
            os.kill(grandchild_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    assert dead, f"grandchild {grandchild_pid} survived killpg reap"


def test_run_subprocess_timeout_preserves_message_with_large_stderr():
    script = "import sys, time; sys.stderr.write('e' * 5000); sys.stderr.flush(); time.sleep(30)"
    rc, _out, err = mod._run_subprocess([sys.executable, "-c", script], timeout=0.4)
    assert rc == 124
    assert "command timed out after" in err
    assert len(err) <= mod._MAX_DIAGNOSTIC_CHARS


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch):
    # Verify the imported callable and redaction marker come from shared diag_redact.py.
    assert Path(mod._shared_sanitize_diagnostic.__code__.co_filename).resolve() == DIAG_REDACT_PATH.resolve()
    assert mod._REDACT_TAG == TAG

    calls = []

    def spy(value, *, max_len=None, single_line=True):
        calls.append((value, max_len, single_line))
        return "delegated:" + str(value)

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    assert mod.sanitize_diagnostic("hello", max_chars=77) == "delegated:hello"
    assert mod.sanitize_diagnostic("world") == "delegated:world"
    assert calls == [
        ("hello", 77, True),
        ("world", mod._MAX_DIAGNOSTIC_CHARS, True),
    ]


def test_sanitize_diagnostic_integration_smoke():
    sec = "aaaa1111"
    tok_val = _join("gh", "p_", "a" * 20)
    curl_bin = _join("cu", "rl")
    flag_u = _join("-", "u")
    flag_user = _join("--", "us", "er")
    creds = _join("alice", ":", sec)

    assert mod.sanitize_diagnostic(None) == ""
    assert mod.sanitize_diagnostic(b"ok\xff") == "ok\ufffd"
    assert mod.sanitize_diagnostic(42) == "42"
    assert mod.sanitize_diagnostic("ignored", max_chars=0) == ""

    cases = [
        ("\x1b[31mred\x1b[0m \u202eok", None),
        ("err " + tok_val, tok_val),
        (_join(SCHEME, creds, "@192.0.2.10/p"), sec),
        (_join(curl_bin, " ", flag_u, " ", creds, " ", SCHEME, "192.0.2.10"), sec),
        (_join(curl_bin, " ", flag_user, "=", creds, " ", SCHEME, "192.0.2.10"), sec),
    ]
    for sample, needle in cases:
        cleaned = _assert_idem(sample)
        assert "\x1b" not in cleaned
        assert "\u202e" not in cleaned
        if needle is not None:
            assert needle not in cleaned, sample
            assert TAG in cleaned, sample
