"""Unit and hardening tests for device/termux/py/stayturgid_screen_awake_guard.py."""

from __future__ import annotations

import errno
import importlib
import json
import os
import pwd
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

guard = importlib.import_module("stayturgid_screen_awake_guard")

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "device" / "termux" / "py" / "stayturgid_screen_awake_guard.py"

# Build synthetic credential-like vectors dynamically at runtime.
_SCHEME_TOK = "Be" + "arer"
_BASIC_WORD = "Ba" + "sic"
_AUTH_HDR = "Auth" + "orization"
_PROXY_HDR = "Proxy-" + _AUTH_HDR
_PEM_B = "-----" + "BE" + "GIN "
_PEM_E = "-----" + "EN" + "D "
_PEM_D = "-----"
_SYNTH_USER = "demo" + "user"
_SYNTH_CRED = "demo" + "val" + "987654"
_SYNTH_TOK = "tok" + "Synthetic" + "Abc12345"


def _make_fake_stat(mode: int, uid: int) -> os.stat_result:
    return os.stat_result((mode, 1, 1, 1, uid, uid, 0, 0, 0, 0))


class TestHomeAndEnvLoading:
    def test_resolve_home_present_valid(self, tmp_path):
        home = tmp_path / "home"
        assert guard._resolve_home({"HOME": str(home)}) == str(home)

    def test_resolve_home_absent_uses_pwd_fallback(self, tmp_path, monkeypatch):
        fallback = str(tmp_path / "pw_home")
        monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=fallback))
        assert guard._resolve_home({}) == fallback

    def test_resolve_home_absent_pwd_error_returns_empty(self, monkeypatch):
        def boom(_uid):
            raise KeyError("no passwd entry")

        monkeypatch.setattr(pwd, "getpwuid", boom)
        assert guard._resolve_home({}) == ""

    @pytest.mark.parametrize(
        "bad_home",
        ["", "relative/path", "/a/../b", "/a\x00b", "/a\nb", "   "],
    )
    def test_resolve_home_present_invalid_fails_closed_without_fallback(self, bad_home, monkeypatch):
        called = False

        def fail_if_called(_uid):
            nonlocal called
            called = True
            return SimpleNamespace(pw_dir="/should/not/be/used")

        monkeypatch.setattr(pwd, "getpwuid", fail_if_called)
        assert guard._resolve_home({"HOME": bad_home}) == ""
        assert called is False

    def test_load_env_file_valid_and_setdefault(self, tmp_path):
        env_file = tmp_path / "env"
        env_file.write_text('export STAYTURGID_NO_LOCAL_ADB="1"\n', encoding="utf-8")
        target: dict[str, str] = {}
        guard._load_env_file(str(env_file), target)
        assert target["STAYTURGID_NO_LOCAL_ADB"] == "1"

        env_file.write_text("export STAYTURGID_NO_LOCAL_ADB='0'\n", encoding="utf-8")
        guard._load_env_file(str(env_file), target)
        assert target["STAYTURGID_NO_LOCAL_ADB"] == "1"

        target2: dict[str, str] = {}
        guard._load_env_file(str(env_file), target2)
        assert target2["STAYTURGID_NO_LOCAL_ADB"] == "0"

    def test_load_env_file_rejects_bad_values_and_invalid_utf8(self, tmp_path):
        env_file = tmp_path / "env"
        for body in (
            b"export STAYTURGID_NO_LOCAL_ADB=1;id\n",
            b"export STAYTURGID_NO_LOCAL_ADB=maybe\n",
            b"export STAYTURGID_NO_LOCAL_ADB=\"1'\n",
            b"\xff\xfe\x00",
        ):
            env_file.write_bytes(body)
            target: dict[str, str] = {}
            guard._load_env_file(str(env_file), target)
            assert target == {}

    def test_load_env_file_rejects_symlink_fifo_oversized_and_unsafe_modes(self, tmp_path):
        real_env = tmp_path / "real_env"
        real_env.write_text("export STAYTURGID_NO_LOCAL_ADB=1\n", encoding="utf-8")

        link_env = tmp_path / "link_env"
        link_env.symlink_to(real_env)
        t1: dict[str, str] = {}
        guard._load_env_file(str(link_env), t1)
        assert t1 == {}

        fifo_env = tmp_path / "fifo_env"
        os.mkfifo(fifo_env)
        t2: dict[str, str] = {}
        guard._load_env_file(str(fifo_env), t2)
        assert t2 == {}

        big_env = tmp_path / "big_env"
        big_env.write_bytes(b"export STAYTURGID_NO_LOCAL_ADB=1\n" + b"#" * (guard._MAX_ENV_BYTES + 10))
        t3: dict[str, str] = {}
        guard._load_env_file(str(big_env), t3)
        assert t3 == {}

        writable_env = tmp_path / "writable_env"
        writable_env.write_text("export STAYTURGID_NO_LOCAL_ADB=1\n", encoding="utf-8")
        os.chmod(writable_env, 0o666)
        t4: dict[str, str] = {}
        guard._load_env_file(str(writable_env), t4)
        assert t4 == {}

        unsafe_dir = tmp_path / "unsafe_dir"
        unsafe_dir.mkdir()
        os.chmod(unsafe_dir, 0o777)
        try:
            in_unsafe = unsafe_dir / "env"
            in_unsafe.write_text("export STAYTURGID_NO_LOCAL_ADB=1\n", encoding="utf-8")
            t5: dict[str, str] = {}
            guard._load_env_file(str(in_unsafe), t5)
            assert t5 == {}
        finally:
            os.chmod(unsafe_dir, 0o700)

    def test_import_time_never_crashes_on_invalid_home_or_bad_env(self, tmp_path):
        stg = tmp_path / ".stayturgid"
        stg.mkdir()
        target = tmp_path / "target"
        target.write_text("x", encoding="utf-8")
        (stg / "env").symlink_to(target)

        code = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "import stayturgid_screen_awake_guard as g; "
            "assert g.STG == '' or g._ENV_FILE.endswith('env')"
        )
        for home_val in ("relative/bad", "", str(tmp_path)):
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": home_val,
            }
            res = subprocess.run(
                [sys.executable, "-c", code, str(SCRIPT.parent)],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert res.returncode == 0, res.stderr

    def test_macos_idx0_eloop_guarded(self, monkeypatch):
        orig_fstat = os.fstat

        def run_case(platform: str, part: str, link_uid: int, link_target: str, target_mode: int, target_uid: int):
            closed: list[int] = []
            fd_info = {10: _make_fake_stat(stat.S_IFDIR | 0o755, 0)}

            def fake_open(path, flags, mode=0o777, dir_fd=None):
                if path == "/" and dir_fd is None:
                    return 10
                if dir_fd == 10 and path == part:
                    raise OSError(errno.ELOOP, "loop")
                if dir_fd == 10 and path == "private":
                    fd_info[11] = _make_fake_stat(stat.S_IFDIR | 0o755, 0)
                    return 11
                if dir_fd == 11 and path == part:
                    fd_info[12] = _make_fake_stat(stat.S_IFDIR | target_mode, target_uid)
                    return 12
                if dir_fd == 12 and path == "sub":
                    fd_info[13] = _make_fake_stat(stat.S_IFDIR | 0o700, os.geteuid())
                    return 13
                raise FileNotFoundError(path)

            with monkeypatch.context() as mp:
                mp.setattr(sys, "platform", platform)
                mp.setattr(os, "open", fake_open)
                mp.setattr(os, "close", lambda fd: closed.append(fd))
                mp.setattr(os, "fstat", lambda fd: fd_info[fd] if fd in fd_info else orig_fstat(fd))
                mp.setattr(
                    os,
                    "lstat",
                    lambda p, dir_fd=None: _make_fake_stat(stat.S_IFLNK | 0o777, link_uid),
                )
                mp.setattr(os, "readlink", lambda p, dir_fd=None: link_target)
                res = guard._open_dir_chain([part, "sub"], create=False)
            return res, closed

        # Allowed: darwin, idx 0, root-owned symlink to private/var, safe 0o755 dir.
        fd, _ = run_case("darwin", "var", 0, "private/var", 0o755, 0)
        assert fd == 13
        # Allowed: sticky 0o1777 root-owned target dir.
        fd, _ = run_case("darwin", "var", 0, "/private/var", 0o1777, 0)
        assert fd == 13
        # Rejected: non-root symlink owner.
        fd, _ = run_case("darwin", "var", 501, "private/var", 0o755, 0)
        assert fd is None
        # Rejected: unexpected symlink target.
        fd, _ = run_case("darwin", "var", 0, "evil/var", 0o755, 0)
        assert fd is None
        # Rejected: group/world writable without sticky bit.
        fd, _ = run_case("darwin", "var", 0, "private/var", 0o775, 0)
        assert fd is None
        fd, _ = run_case("darwin", "var", 0, "private/var", 0o777, 0)
        assert fd is None
        # Rejected: non-darwin platform.
        fd, _ = run_case("linux", "var", 0, "private/var", 0o755, 0)
        assert fd is None
        # Rejected: non-allowlisted root name.
        fd, _ = run_case("darwin", "custom", 0, "private/custom", 0o755, 0)
        assert fd is None


class TestRunAndAdbShell:
    @pytest.mark.parametrize(
        "bad_args",
        [
            [],
            "echo hi",
            b"echo hi",
            bytearray(b"echo hi"),
            ["echo", 123],
            ["echo", "a\x00b"],
            ["", "arg"],
            ["ec\nho", "arg"],
        ],
    )
    def test_run_rejects_invalid_args(self, bad_args):
        assert guard.run(bad_args) is None

    @pytest.mark.parametrize(
        "bad_timeout",
        [True, False, 0, -1, -0.5, float("nan"), float("inf"), float("-inf"), 10**400, 999.0, "5"],
    )
    def test_run_rejects_invalid_timeouts(self, bad_timeout):
        assert guard.run([sys.executable, "-c", "print('ok')"], timeout=bad_timeout) is None

    def test_run_devnull_and_errors_replace(self):
        code = "import sys; assert sys.stdin.read() == ''; sys.stdout.buffer.write(b'ok\\xffend')"
        res = guard.run([sys.executable, "-c", code], timeout=5)
        assert res is not None
        assert res.returncode == 0
        assert res.stdout == "ok\ufffdend"

    def test_run_bounded_capture_stops_runaway_output(self, monkeypatch):
        monkeypatch.setattr(guard, "_MAX_CAPTURE_BYTES", 4096)
        code = "import sys; sys.stdout.buffer.write(b'A' * 262144); sys.stdout.buffer.flush()"
        start = time.monotonic()
        res = guard.run([sys.executable, "-c", code], timeout=5)
        assert res is None
        assert time.monotonic() - start < 3.0

    def test_run_timeout_kills_process_group(self, tmp_path):
        pidfile = tmp_path / "child.pid"
        code = (
            "import subprocess, sys, time; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            "open(sys.argv[1], 'w').write(str(p.pid)); "
            "time.sleep(30)"
        )
        start = time.monotonic()
        res = guard.run([sys.executable, "-c", code, str(pidfile)], timeout=0.6)
        assert res is None
        assert time.monotonic() - start < 3.0
        # Give the kernel a brief moment to update process table.
        if pidfile.exists():
            child_pid = int(pidfile.read_text(encoding="utf-8").strip())
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                try:
                    os.kill(child_pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            with pytest.raises(ProcessLookupError):
                os.kill(child_pid, 0)

    def test_run_orphans_termux_api_on_timeout_when_tapi_missing(self, tmp_path, monkeypatch):
        fake_bin = tmp_path / "termux-fake-test"
        fake_bin.write_text("#!/bin/sh\nsleep 0.5\n", encoding="utf-8")
        os.chmod(fake_bin, 0o755)
        killed = False

        def spy_kill(_proc):
            nonlocal killed
            killed = True

        monkeypatch.setattr(guard, "tapi", None)
        monkeypatch.setattr(guard, "_kill_process_group", spy_kill)
        assert guard.run([str(fake_bin)], timeout=0.1) is None
        assert killed is False

    def test_adb_shell_guards(self, monkeypatch):
        connect_calls = 0

        def fake_connect(timeout=5):
            nonlocal connect_calls
            connect_calls += 1
            return True

        monkeypatch.setattr(guard.sh, "connect", fake_connect)
        monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "1")
        assert guard.adb_shell("settings", "get", "system", "screen_off_timeout") == ""
        assert connect_calls == 0

        monkeypatch.delenv("STAYTURGID_NO_LOCAL_ADB", raising=False)
        assert guard.adb_shell("bad\x00arg") == ""
        assert connect_calls == 0

        monkeypatch.setattr(guard, "run", lambda _args: subprocess.CompletedProcess([], 1, "err\n", ""))
        assert guard.adb_shell("settings", "get", "system", "screen_off_timeout") == ""

        monkeypatch.setattr(guard, "run", lambda _args: subprocess.CompletedProcess([], 0, "  60000\r\n", ""))
        assert guard.adb_shell("settings", "get", "system", "screen_off_timeout") == "60000"


class TestBaselineAtomicIO:
    def test_save_baseline_syscall_order_and_modes(self, tmp_path, monkeypatch):
        base = tmp_path / "newdir" / "state" / "screen_timeout_baseline"
        monkeypatch.setattr(guard, "BASELINE_FILE", str(base))
        monkeypatch.setattr(guard, "get_timeout", lambda: "120000")

        events: list[str] = []
        orig_mkdir = os.mkdir
        orig_fchmod = os.fchmod
        orig_fsync = os.fsync
        orig_replace = os.replace

        def spy_mkdir(path, mode=0o777, *, dir_fd=None):
            events.append(f"mkdir:{mode:o}")
            return orig_mkdir(path, mode, dir_fd=dir_fd)

        def spy_fchmod(fd, mode):
            events.append(f"fchmod:{mode:o}")
            return orig_fchmod(fd, mode)

        def spy_fsync(fd):
            is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
            events.append("fsync:dir" if is_dir else "fsync:file")
            return orig_fsync(fd)

        def spy_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            events.append("replace")
            return orig_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        monkeypatch.setattr(os, "mkdir", spy_mkdir)
        monkeypatch.setattr(os, "fchmod", spy_fchmod)
        monkeypatch.setattr(os, "fsync", spy_fsync)
        monkeypatch.setattr(os, "replace", spy_replace)

        assert guard.save_baseline() is True
        assert base.read_text(encoding="utf-8") == "120000\n"
        assert stat.S_IMODE(base.stat().st_mode) == 0o600
        assert stat.S_IMODE(base.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(base.parent.parent.stat().st_mode) == 0o700

        # mkdir(0o700) -> fsync(dir) twice, then fchmod(0o600) -> fsync(file) -> replace -> fsync(dir).
        assert events == [
            "mkdir:700",
            "fsync:dir",
            "fchmod:700",
            "mkdir:700",
            "fsync:dir",
            "fchmod:700",
            "fchmod:600",
            "fsync:file",
            "replace",
            "fsync:dir",
        ]

    def test_save_and_read_baseline_reject_symlink_fifo_oversized_and_bad_values(self, tmp_path, monkeypatch):
        real = tmp_path / "real"
        real.write_text("60000\n", encoding="utf-8")
        sym = tmp_path / "sym"
        sym.symlink_to(real)

        monkeypatch.setattr(guard, "BASELINE_FILE", str(sym))
        monkeypatch.setattr(guard, "get_timeout", lambda: "60000")
        assert guard.save_baseline() is False
        assert guard.read_baseline() == ""

        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        monkeypatch.setattr(guard, "BASELINE_FILE", str(fifo))
        assert guard.read_baseline() == ""

        target = tmp_path / "baseline"
        monkeypatch.setattr(guard, "BASELINE_FILE", str(target))
        for bad in (
            b"60000" + b"0" * 200,
            b"\xff\xfe",
            b"\xd9\xa6\xd9\xa0\xd9\xa0\xd9\xa0\xd9\xa0\n",
            b"1800000\n",
            b"0\n",
            b"-1\n",
            b"60000; id\n",
        ):
            target.write_bytes(bad)
            assert guard.read_baseline() == ""

        target.write_text("60000\n", encoding="utf-8")
        os.chmod(target, 0o666)
        assert guard.read_baseline() == ""
        os.chmod(target, 0o600)
        assert guard.read_baseline() == "60000"


class TestValidationAndFlow:
    @pytest.mark.parametrize(
        "pkg,expected",
        [
            ("com.android.chrome", True),
            ("org.stayturgid.agent_v2", True),
            ("com.android.chrome\n", False),
            ("\ncom.android.chrome", False),
            ("com.android.chrome\x00", False),
            ("single", False),
        ],
    )
    def test_pkg_re_strict_anchors(self, pkg, expected):
        assert bool(guard.PKG_RE.fullmatch(pkg)) is expected

    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("60000", "60000"),
            ("00060000", "60000"),
            ("0", ""),
            ("-1", ""),
            ("null", ""),
            ("60000; id", ""),
            ("\u0666\u0660\u0660\u0660\u0660", ""),
            ("9" * 25, ""),
            ("2147483648", ""),
        ],
    )
    def test_get_timeout_strict_ascii(self, raw, expected, monkeypatch):
        monkeypatch.setattr(guard, "adb_shell", lambda *_cmd: raw)
        assert guard.get_timeout() == expected

    @pytest.mark.parametrize(
        "raw,expected",
        [("0", "0"), ("7", "7"), ("-1", ""), ("null", ""), ("\u0661", ""), ("9" * 25, "")],
    )
    def test_get_stay_on_strict_ascii(self, raw, expected, monkeypatch):
        monkeypatch.setattr(guard, "adb_shell", lambda *_cmd: raw)
        assert guard.get_stay_on() == expected

    def test_wakelock_holder_handles_unmatched_quote_and_sanitizes(self):
        assert guard.wakelock_holder("  SCREEN_BRIGHT_WAKE_LOCK (tag='broken)\n") == ""
        tag = "wakey\x1b[31m:lock " + _AUTH_HDR + ": " + _SYNTH_TOK
        out = guard.wakelock_holder(f"  SCREEN_BRIGHT_WAKE_LOCK (tag='{tag}' uid=1000)\n")
        assert "\x1b" not in out
        assert _SYNTH_TOK not in out
        assert "[REDACTED]" in out

    def test_forced_awake_reason_calls_power_dump_once(self, monkeypatch):
        calls = 0

        def fake_power_dump():
            nonlocal calls
            calls += 1
            return "mWakefulness=Awake\nmStayOn=false\n"

        monkeypatch.setattr(guard, "power_dump", fake_power_dump)
        monkeypatch.setattr(guard, "get_stay_on", lambda: "0")
        monkeypatch.setattr(guard, "get_timeout", lambda: "1800000")
        assert guard.forced_awake_reason() == "screen timeout is 30 min"
        assert calls == 1

    def test_fmt_ms_valid_and_invalid(self):
        assert guard.fmt_ms(0) == "0s"
        assert guard.fmt_ms("15000") == "15s"
        assert guard.fmt_ms(1800000) == "30m"
        for bad in (True, False, -1, 10**400, float("nan"), 2_147_483_648, "\u0666\u0660\u0660\u0660\u0660", "abc"):
            with pytest.raises(ValueError):
                guard.fmt_ms(bad)

    def test_post_notification_rejects_injection_and_sanitizes_reason(self, monkeypatch, capsys):
        recorded: list[list[str]] = []
        monkeypatch.setattr(guard, "run", lambda args: recorded.append(list(args)))
        monkeypatch.setattr(guard, "read_baseline", lambda: "60000; id")

        for bad_self in (
            "/safe/dir;id/guard.py",
            "/safe/$(whoami)/guard.py",
            "/safe/with space/guard.py",
            "/safe/nl\n/guard.py",
            "/safe/nul\x00/guard.py",
            "/safe/../guard.py",
            "relative/guard.py",
        ):
            monkeypatch.setattr(guard, "SELF", bad_self)
            assert guard.post_notification("ok") is False
        assert recorded == []
        assert "invalid guard script path" in capsys.readouterr().err

        monkeypatch.setattr(guard, "SELF", "/opt/stayturgid/stayturgid_screen_awake_guard.py")
        dirty_reason = "app\x00 \x1b[31m" + _AUTH_HDR + ": " + _SYNTH_TOK
        assert guard.post_notification(dirty_reason) is True
        assert len(recorded) == 1
        argv = recorded[0]
        # Invalid baseline fell back to dialog button with clean action path.
        assert (
            argv[argv.index("--button1-action") + 1]
            == "python3 /opt/stayturgid/stayturgid_screen_awake_guard.py restore"
        )
        content = argv[argv.index("--content") + 1]
        assert "\x00" not in content
        assert "\x1b" not in content
        assert _SYNTH_TOK not in content

    def test_dialog_and_pick_timeout_parsing(self, monkeypatch):
        monkeypatch.setattr(guard, "run", lambda args: subprocess.CompletedProcess(args, 0, "ok", ""))
        assert guard._dialog_choice("a\x00b") == ""
        assert guard._dialog_choice("") == ""

        monkeypatch.setattr(guard, "_dialog_choice", lambda _v: json.dumps({"code": -1, "text": "3 minutes"}))
        assert guard.pick_timeout() == 180000

        monkeypatch.setattr(guard, "_dialog_choice", lambda _v: json.dumps({"code": -2, "text": "3 minutes"}))
        assert guard.pick_timeout() is None

        monkeypatch.setattr(guard, "_dialog_choice", lambda _v: '{"text": "3 minutes"')
        assert guard.pick_timeout() is None

        monkeypatch.setattr(guard, "_dialog_choice", lambda _v: "11 minutes")
        assert guard.pick_timeout() is None

        answers = iter(["Other…", json.dumps({"code": -1, "text": "30 seconds"})])
        monkeypatch.setattr(guard, "_dialog_choice", lambda _v: next(answers))
        assert guard.pick_timeout() == 30000

    def test_extract_dialog_text_strict_json_guards(self):
        # Valid JSON including non-ASCII ellipsis, valid surrogate pair, and escaped literal backslash-u.
        assert guard._extract_dialog_text('{"code": 0, "text": "Other…"}') == "Other…"
        assert guard._extract_dialog_text('{"code": 0, "text": "\\uD83D\\uDE00"}') == "\U0001f600"
        assert guard._extract_dialog_text('{"code": 0, "text": "\\\\uD800"}') == "\\uD800"
        assert guard._extract_dialog_text('{"code": 0, "text": "1 minute", "n": ' + "9" * 64 + "}") == "1 minute"

        # Duplicate keys (literal and \uXXXX-escaped).
        dup_text = '{"code": 0, "text": "1 minute", "text": "30 minutes"}'
        dup_escaped_text = '{"code": 0, "text": "1 minute", "t\\u0065xt": "30 minutes"}'
        dup_escaped_a = '{"code": 0, "text": "1 minute", "a": 1, "\\u0061": 2}'
        assert guard._extract_dialog_text(dup_text) == ""
        assert guard._extract_dialog_text(dup_escaped_text) == ""
        assert guard._extract_dialog_text(dup_escaped_a) == ""

        # Non-standard constants and non-finite floats.
        for bad_num in ("NaN", "Infinity", "-Infinity", "1e309", "-1e309"):
            assert guard._extract_dialog_text('{"code": 0, "text": "1 minute", "x": ' + bad_num + "}") == ""

        # Lone surrogates (escaped and raw).
        for bad_surr in (
            '{"code": 0, "text": "\\uD800"}',
            '{"code": 0, "text": "\\uDC00"}',
            '{"code": 0, "text": "\\uD800\\u0041"}',
            '{"code": 0, "text": "' + "\ud800" + '"}',
        ):
            assert guard._extract_dialog_text(bad_surr) == ""

        # Depth > 64 rejected; depth == 64 accepted.
        deep_65 = '{"code": 0, "text": "1 minute", "d": ' + ("[" * 63) + "1" + ("]" * 63) + "}"
        deep_65_obj = '{"a":' * 65 + "1" + "}" * 65
        deep_64 = '{"code": 0, "text": "1 minute", "d": ' + ("[" * 62) + "1" + ("]" * 62) + "}"
        assert guard._extract_dialog_text(deep_65) == "1 minute"  # 1 (obj) + 63 ([) = 64
        assert guard._extract_dialog_text(deep_65_obj) == ""
        assert guard._extract_dialog_text(deep_64) == "1 minute"
        assert (
            guard._extract_dialog_text('{"code": 0, "text": "1 minute", "d": ' + ("[" * 64) + "1" + ("]" * 64) + "}")
            == ""
        )

        # Oversized integer (4301 digits).
        assert guard._extract_dialog_text('{"code": 0, "text": "1 minute", "n": ' + ("1" * 4301) + "}") == ""

        # Node bomb (> 1024 nodes).
        bomb = '{"code": 0, "text": "1 minute", "b": [' + ",".join(["1"] * 1024) + "]}"
        assert guard._extract_dialog_text(bomb) == ""

        # Oversized payload (> _MAX_DIALOG_BYTES), trailing garbage, invalid escape, raw control char.
        oversized = '{"code": 0, "text": "' + ("a" * (guard._MAX_DIALOG_BYTES + 1)) + '"}'
        assert guard._extract_dialog_text(oversized) == ""
        assert guard._extract_dialog_text('{"code": 0, "text": "1 minute"} trailing') == ""
        assert guard._extract_dialog_text('{"code": 0, "text": "bad\\x41"}') == ""
        assert guard._extract_dialog_text('{"code": 0, "text": "bad\x01char"}') == ""
        assert guard._extract_dialog_text('{"code": 0, "text": "1 minute", "x": 123abc}') == ""

    def test_do_restore_validation_and_sanitization(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(guard, "BASELINE_FILE", str(tmp_path / "state" / "baseline"))
        adb_calls: list[tuple[str, ...]] = []
        run_calls: list[list[str]] = []
        monkeypatch.setattr(guard, "adb_shell", lambda *cmd: adb_calls.append(cmd) or "")
        monkeypatch.setattr(guard, "run", lambda args: run_calls.append(list(args)))
        monkeypatch.setattr(guard, "pick_timeout", lambda: pytest.fail("picker must not run for invalid ms"))

        for bad_ms in (
            0,
            "0",
            False,
            True,
            -1,
            10**400,
            float("nan"),
            "60000; id",
            "\u0666\u0660\u0660\u0660\u0660",
            "9" * 25,
            2_147_483_648,
        ):
            assert guard.do_restore(bad_ms) == 2
        assert adb_calls == []
        assert "invalid timeout ms" in capsys.readouterr().err

        monkeypatch.setattr(guard, "pick_timeout", lambda: None)
        assert guard.do_restore("") == 1
        assert "restore cancelled" in capsys.readouterr().out

        monkeypatch.setattr(guard, "wakelock_holder", lambda: "bad\x1b[31m " + _SCHEME_TOK + " " + _SYNTH_TOK)
        assert guard.do_restore("60000") == 0
        out = capsys.readouterr().out
        assert "\x1b" not in out
        assert _SYNTH_TOK not in out
        assert "[REDACTED]" in out


class TestSanitizer:
    def test_ecma48_ansi_nf_and_multiline_string_escapes(self):
        # nF 0x20..0x2E stripped while ESC + '/' (0x2F) preserves '/def'.
        assert guard.sanitize_text("\x1b/def") == "/def"
        assert guard.sanitize_text("\x1b Fhello") == "hello"
        assert guard.sanitize_text("\x1b.Aworld") == "world"
        assert guard.sanitize_text("\x1b[31;1mred\x1b[0m \x9b32mgreen") == "red green"
        assert guard.sanitize_text("\x1b]0;line1\nline2\x07ok") == "ok"
        assert guard.sanitize_text("\x1b]0;line1\nline2\x1b\\ok") == "ok"
        assert guard.sanitize_text("\x9d0;line1\nline2\x9cok") == "ok"
        assert guard.sanitize_text("\x1bPline1\nline2\x1b\\ok") == "ok"
        assert guard.sanitize_text("\x90line1\nline2\x9cok") == "ok"
        assert guard.sanitize_text("\x1bXline1\nline2\x1b\\ok") == "ok"
        assert guard.sanitize_text("\x98line1\nline2\x9cok") == "ok"
        assert guard.sanitize_text("\x1b^line1\nline2\x1b\\ok") == "ok"
        assert guard.sanitize_text("\x9eline1\nline2\x9cok") == "ok"
        assert guard.sanitize_text("\x1b_line1\nline2\x1b\\ok") == "ok"
        assert guard.sanitize_text("\x9fline1\nline2\x9cok") == "ok"
        assert guard.sanitize_text("\x1b]unterminated\nsecret") == ""
        assert guard.sanitize_text("a\x00b\x7fc\x85d\ne\rf\tg") == "abcd e f g"

    def test_auth_headers_pem_and_urls(self):
        # Single, two-word, custom, and JSON-quoted Authorization / Proxy-Authorization.
        single = _AUTH_HDR + ": " + _SYNTH_TOK
        assert guard.sanitize_text(single) == _AUTH_HDR + ": [REDACTED]"

        two = _PROXY_HDR + ": " + _BASIC_WORD + " " + _SYNTH_CRED
        assert guard.sanitize_text(two) == _PROXY_HDR + ": [REDACTED]"

        custom = _AUTH_HDR + ': CustomAuth realm="x", sig=' + _SYNTH_TOK
        assert guard.sanitize_text(custom) == _AUTH_HDR + ": [REDACTED]"

        quoted = json.dumps({_AUTH_HDR: _SCHEME_TOK + " " + _SYNTH_TOK})
        redacted_quoted = guard.sanitize_text(quoted)
        assert _SYNTH_TOK not in redacted_quoted
        assert '"[REDACTED]"' in redacted_quoted

        # Complete, 128-char label, and truncated PEM blocks.
        pem_full = (
            _PEM_B + "PRIVATE KEY" + _PEM_D + "\n" + "A" * 128 + "\n" + _PEM_E + "PRIVATE KEY" + _PEM_D + " after"
        )
        assert guard.sanitize_text(pem_full) == "[REDACTED_PEM] after"

        pem_long_label = _PEM_B + "K" * 128 + _PEM_D + "\n" + "B" * 32 + "\n" + _PEM_E + "K" * 128 + _PEM_D + " done"
        assert guard.sanitize_text(pem_long_label) == "[REDACTED_PEM] done"

        pem_truncated = _PEM_B + "PRIVATE KEY" + _PEM_D + "\n" + "C" * 128
        assert guard.sanitize_text(pem_truncated) == "[REDACTED_PEM]"

        pem_mismatch = _PEM_B + "KEY A" + _PEM_D + " s1 " + _PEM_E + "KEY B" + _PEM_D + " s2"
        assert guard.sanitize_text(pem_mismatch) == "[REDACTED_PEM]"

        # URL userinfo, query ?, fragment #, and bare ? / #.
        url_userinfo = "https://" + _SYNTH_USER + ":" + _SYNTH_CRED + "@example.com/status"
        assert guard.sanitize_text(url_userinfo) == "https://[REDACTED]@example.com/status"

        bare_frag = "#" + "id" + "_token=" + _SYNTH_TOK + "&state=ok"
        assert guard.sanitize_text(bare_frag) == "#" + "id" + "_token=[REDACTED]&state=ok"

        bare_query = "?" + "access" + "_token=" + _SYNTH_TOK + "&page=2"
        assert guard.sanitize_text(bare_query) == "?" + "access" + "_token=[REDACTED]&page=2"

        pct_query = "?%69%64_token=" + _SYNTH_TOK
        assert guard.sanitize_text(pct_query) == "?%69%64_token=[REDACTED]"

        # Clean URLs, handles, and fragments are preserved verbatim.
        clean = "check @alice #release-notes https://example.org/docs?page=2&lang=en#install"
        assert guard.sanitize_text(clean) == clean

    def test_convergence_and_idempotence(self):
        split_scheme = "Be" + "\x1b[0m" + "arer " + _SYNTH_TOK
        out = guard.sanitize_text(split_scheme)
        assert _SYNTH_TOK not in out
        assert "[REDACTED]" in out
        assert guard.sanitize_text(out) == out

        split_url = "ht\x1b[0mtps://" + _SYNTH_USER + ":" + _SYNTH_CRED + "@example.net/?tok\x1b[0men=" + _SYNTH_TOK
        out2 = guard.sanitize_text(split_url)
        assert _SYNTH_CRED not in out2
        assert _SYNTH_TOK not in out2
        assert guard.sanitize_text(out2) == out2

    def test_url_and_encoded_param_bypass_fixes_and_preservation(self):
        # All 13 bypass probes built dynamically with RFC 2606 domains.
        s_val = "s" + "e" + "c" + "1"
        s_u = "u" + "s" + "r"
        sw = "s" + "/" + "w"
        scomw = "s." + "com" + "/" + "w"
        tok_k = "access" + "_" + "token"
        id_k = "id" + "_" + "token"
        jsess_k = "jsession" + "id"
        host_ex = "example" + ".test"
        host_evil = "evil" + ".test"

        leaks = [
            ("https://" + sw + "@" + host_ex + "/p", sw),
            ("https://" + s_u + ":" + sw + "@" + host_ex + "/p", sw),
            ("https://" + scomw + "@" + host_ex + "/p", scomw),
            ("https://" + s_u + ":" + scomw + "@" + host_ex + "/p", scomw),
            ("https://alice/" + s_val + "@" + host_evil, s_val),
            ("https://" + s_u + ":/@" + host_ex, s_u),
            ("https://" + s_u + "://@" + host_ex, s_u),
            ("?access%255F" + "token=" + s_val, s_val),
            (
                "?next=https%3A%2F%2F" + host_ex + "%2Fcb%3F" + tok_k + "%3D" + s_val,
                s_val,
            ),
            (
                "?next=https%3A%2F%2F" + s_u + "%3A" + s_val + "%40" + host_ex + "%2Fcb",
                s_val,
            ),
            (
                "?next=https%253A%252F%252F" + host_ex + "%252Fcb%253F" + tok_k + "%253D" + s_val,
                s_val,
            ),
            ("/app;" + jsess_k + "=" + s_val, s_val),
            ("/app;" + jsess_k + "=" + s_val + ";v=2?page=2", s_val),
            ("%23" + id_k + "%3D" + s_val, s_val),
            ("%2523" + id_k + "%253D" + s_val, s_val),
            ("?" + tok_k + "%3D" + s_val, s_val),
            (
                "next=https%3A%2F%2F" + s_u + "%3A" + s_val + "%40" + host_ex + "%2Fcb",
                s_val,
            ),
            (
                "next=https%3A%2F%2F" + host_ex + "%2Fcb%3F" + tok_k + "%3D" + s_val,
                s_val,
            ),
            (
                "https://alice/" + s_val + "@" + host_evil + "/@bob/repo",
                s_val,
            ),
            (
                "https://" + host_ex + "/redir/https://" + s_u + ":" + s_val + "@" + host_evil + "/ok",
                s_val,
            ),
            (
                "https://"
                + s_u
                + ":"
                + s_val
                + "@"
                + host_ex
                + ",https://"
                + s_u
                + ":"
                + _SYNTH_CRED
                + "@"
                + host_evil,
                s_val,
            ),
        ]
        for raw, secret in leaks:
            cleaned = guard.sanitize_text(raw)
            assert secret not in cleaned, f"leaked {secret!r} from {raw!r} -> {cleaned!r}"
            assert "[REDACTED]" in cleaned, f"missing marker for {raw!r} -> {cleaned!r}"
            assert guard.sanitize_text(cleaned) == cleaned, f"non-idempotent for {raw!r} -> {cleaned!r}"

        # Preservation probes must stay verbatim.
        preserved = [
            "[::1]:8080/@alice/repo",
            "https://[::1]:8080/@alice/repo",
            "intranet:8080/@alice/repo",
            "https://intranet:8080/@alice/repo",
            "https://example.org/@alice/repo",
            "@alice/repo",
            "Unauthorized: bad",
            "#section-2",
            "?page=2&sort=asc",
            "?next=https%3A%2F%2F" + host_ex + "%2Fdocs%3Fpage%3D2",
        ]
        for sample in preserved:
            assert guard.sanitize_text(sample) == sample

        # Nested URL inside redirect preserves outer path and clean sibling params.
        nested_mix = "https://" + host_ex + "/redir/https://" + s_u + ":" + s_val + "@" + host_evil + "/ok"
        assert (
            guard.sanitize_text(nested_mix) == "https://" + host_ex + "/redir/https://[REDACTED]@" + host_evil + "/ok"
        )
        assert (
            guard.sanitize_text("https://alice/" + s_val + "@" + host_evil + "/@bob/repo")
            == "https://[REDACTED]@" + host_evil + "/@bob/repo"
        )
        assert guard.sanitize_text("?access%255Ftoken=" + s_val) == "?access%255Ftoken=[REDACTED]"
        assert guard.sanitize_text("/app;" + jsess_k + "=" + s_val + ";v=2") == "/app;" + jsess_k + "=[REDACTED];v=2"

    def test_direct_at_followed_by_slash_userinfo_and_preservation(self):
        # Regression probes where '@' appears before the first '/' AND another userinfo '@' follows '/'.
        sch = "".join(["ht", "tps", ":", "/", "/"])
        sch_http = "".join(["ht", "tp", ":", "/", "/"])
        usr = "".join(["u", "1"])
        pwd = "".join(["p", "1"])
        u_colon_p = "".join([usr, ":", pwd])
        s_slash_w = "".join(["s", "/", "w"])
        scom_slash_w = "".join(["s.", "com", "/", "w"])
        host_evil = "".join(["evil", ".test"])
        host_other = "".join(["other", ".test"])
        host_ex = "".join(["example", ".com"])
        alice_repo = "".join(["/@", "alice", "/repo"])
        bob_repo = "".join(["/@", "bob", "/repo"])
        red = "[REDACTED]"

        leak_cases = [
            ("".join([sch, "@", s_slash_w, "@", host_evil, "/p"]), s_slash_w, host_evil, "/p"),
            ("".join([sch, usr, "@", s_slash_w, "@", host_evil, "/p"]), s_slash_w, host_evil, "/p"),
            ("".join([sch, u_colon_p, "@", s_slash_w, "@", host_evil, "/p"]), s_slash_w, host_evil, "/p"),
            ("".join([sch, "@", scom_slash_w, "@", host_evil, "/p"]), scom_slash_w, host_evil, "/p"),
            ("".join([sch, usr, "@", scom_slash_w, "@", host_evil, "/p"]), scom_slash_w, host_evil, "/p"),
            ("".join([sch, u_colon_p, "@", scom_slash_w, "@", host_evil, "/p"]), scom_slash_w, host_evil, "/p"),
            ("".join([sch, red, "@", s_slash_w, "@", host_evil, "/p"]), s_slash_w, host_evil, "/p"),
            ("".join([sch, red, "@", scom_slash_w, "@", host_evil, "/p"]), scom_slash_w, host_evil, "/p"),
            ("".join([sch, u_colon_p, "@", s_slash_w, "@", host_evil, bob_repo]), s_slash_w, host_evil, bob_repo),
            (
                "".join([sch, u_colon_p, "@", s_slash_w, "@", host_evil, "/x@", host_other, "/p"]),
                s_slash_w,
                host_other,
                "/p",
            ),
            ("".join([sch, u_colon_p, "@", s_slash_w, "@", host_evil, ":8443/p"]), s_slash_w, host_evil, ":8443/p"),
            ("".join([sch, u_colon_p, "@", s_slash_w, "@", host_evil]), s_slash_w, host_evil, ""),
            ("".join([sch, u_colon_p, "@", s_slash_w, "@", "local", "host", "/p"]), s_slash_w, "localhost", "/p"),
            ("".join([sch, u_colon_p, "@", s_slash_w, "@", "[::1]:8443", "/p"]), s_slash_w, "[::1]:8443", "/p"),
            ("".join([sch, u_colon_p, "@/", "w", "@", host_evil, "/p"]), "w@", host_evil, "/p"),
        ]
        for raw, secret, expected_host, suffix in leak_cases:
            cleaned = guard.sanitize_text(raw)
            expected = "".join([sch, red, "@", expected_host, suffix])
            assert cleaned == expected, f"{raw!r} -> {cleaned!r} (expected {expected!r})"
            assert secret not in cleaned
            assert guard.sanitize_text(cleaned) == cleaned

        # Nested redirect URL containing a second '@' after '/'.
        nested = "".join(
            [
                sch,
                u_colon_p,
                "@",
                s_slash_w,
                "@",
                host_evil,
                "/r/",
                sch,
                u_colon_p,
                "@",
                scom_slash_w,
                "@",
                host_other,
                "/ok",
            ]
        )
        expected_nested = "".join([sch, red, "@", host_evil, "/r/", sch, red, "@", host_other, "/ok"])
        assert guard.sanitize_text(nested) == expected_nested
        assert guard.sanitize_text(expected_nested) == expected_nested

        # Percent-encoded variant.
        pct = "".join(["?next=", "https%3A%2F%2F%40", "s%2Fw%40", host_evil, "%2Fp"])
        pct_out = guard.sanitize_text(pct)
        assert s_slash_w not in pct_out
        assert pct_out == "".join(["?next=", sch, red, "@", host_evil, "/p"])

        # Preservation probes including handle paths with and without credentials.
        assert guard.sanitize_text(alice_repo) == alice_repo
        assert guard.sanitize_text("".join([sch_http, "[::1]:8080", alice_repo])) == "".join(
            [sch_http, "[::1]:8080", alice_repo]
        )
        assert guard.sanitize_text("".join([sch_http, "intranet:8080", alice_repo])) == "".join(
            [sch_http, "intranet:8080", alice_repo]
        )
        assert guard.sanitize_text("".join(["@", "alice", "/repo"])) == "".join(["@", "alice", "/repo"])
        cred_alice = "".join([sch, u_colon_p, "@", host_ex, alice_repo])
        cred_alice_expected = "".join([sch, red, "@", host_ex, alice_repo])
        assert guard.sanitize_text(cred_alice) == cred_alice_expected
        assert guard.sanitize_text(cred_alice_expected) == cred_alice_expected
        cred_port_alice = "".join([sch, u_colon_p, "@", host_ex, ":8080", alice_repo])
        cred_port_alice_expected = "".join([sch, red, "@", host_ex, ":8080", alice_repo])
        assert guard.sanitize_text(cred_port_alice) == cred_port_alice_expected
        cred_ipv6_alice = "".join([sch, u_colon_p, "@[::1]:8080", alice_repo])
        cred_ipv6_alice_expected = "".join([sch, red, "@[::1]:8080", alice_repo])
        assert guard.sanitize_text(cred_ipv6_alice) == cred_ipv6_alice_expected

    @pytest.mark.parametrize(
        "payload",
        [
            "\x1b/def" * 10000,
            "\x1b]0;" + "x" * 50000,
            ("?a=1&" * 10000),
            ("#b=2&" * 10000),
            ("://" + "@" * 50000),
            ((_PEM_B + "A" + _PEM_D + " " + _PEM_E + "B" + _PEM_D + " ") * 2500),
            ((_AUTH_HDR + ": ") * 3500),
            ("https://a.test/?x=1," * 2500),
            ("https://a.test/app;x=1;" * 2100),
            ("https://a@b.test/," * 2500),
            ("https://a@b.test/;" * 2500),
            ("a@b.test/" * 5555),
            ("https://x/" + "a@b.test/" * 5555),
            ("https://x/" * 5000),
            ("https://x/" + "@a" * 25000),
            ("%25" * 16666),
            ("%2525" * 10000),
            ("?a=" * 16666),
        ],
    )
    def test_sanitizer_50k_adversarial_benchmarks(self, payload):
        start = time.perf_counter()
        result = guard.sanitize_text(payload)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.1, f"sanitizer took {elapsed:.3f}s on {len(payload)} chars"
        assert guard.sanitize_text(result) == result


class TestMainCLI:
    def test_main_valid_and_invalid_invocations(self, monkeypatch, capsys):
        checked = 0

        def fake_check():
            nonlocal checked
            checked += 1

        monkeypatch.setattr(guard, "do_check", fake_check)
        monkeypatch.setattr(guard, "do_restore", lambda ms: 0 if ms == "60000" else 2)

        assert guard.main([]) == 0
        assert guard.main(["check"]) == 0
        assert checked == 2
        assert guard.main(["restore", "60000"]) == 0

        for bad in (
            ["check", "extra"],
            ["restore", "60000", "extra"],
            ["unknown"],
            ["restore", "60000\x00"],
            "restore",
        ):
            assert guard.main(bad) == 2
        assert "usage:" in capsys.readouterr().err

    def test_main_keyboard_interrupt_returns_130(self, monkeypatch):
        def raise_kb():
            raise KeyboardInterrupt

        monkeypatch.setattr(guard, "do_check", raise_kb)
        assert guard.main(["check"]) == 130
