"""Unit tests for strict native-agent rollout verification."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "control" / "tools" / "native-agent" / "rollout.py"
SPEC = importlib.util.spec_from_file_location("native_agent_rollout", MODULE_PATH)
assert SPEC and SPEC.loader
rollout = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rollout)


def test_pids_filters_non_numeric_output() -> None:
    assert rollout._pids("123 456\nwarning") == ["123", "456"]
    assert rollout._pids(None) == []


def test_stop_stale_user_services_kills_every_pid(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd, timeout=120, env=None):
        calls.append(cmd)
        stdout = "101 202\n" if any("pidof" in part for part in cmd) else ""
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(rollout, "_run", fake_run)
    monkeypatch.setattr(rollout.time, "sleep", lambda _seconds: None)

    assert rollout.stop_stale_user_services("serial") == ["101", "202"]
    assert calls[-1] == ["adb", "-s", "serial", "shell", "kill", "101", "202"]


def test_ensure_apk_passes_jdk_environment_to_build(tmp_path, monkeypatch) -> None:
    apk = tmp_path / "app-debug.apk"
    observed = {}

    def fake_run(cmd, timeout=120, env=None):
        observed["cmd"] = cmd
        observed["env"] = env
        apk.write_bytes(b"apk")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(rollout, "APK", apk)
    monkeypatch.setattr(rollout, "_run", fake_run)

    assert rollout.ensure_apk() == apk
    assert observed["cmd"] == ["just", "agent-assemble"]
    assert observed["env"] is not None


def test_rollout_announces_using_and_free_on_failure(monkeypatch, capsys) -> None:
    def fail(_label: str, _serial: str) -> bool:
        raise RuntimeError("test failure")

    monkeypatch.setattr(rollout, "_rollout_one", fail)

    with pytest.raises(RuntimeError, match="test failure"):
        rollout.rollout_one("hd8", "serial")

    output = capsys.readouterr().out
    assert output.count("🚨📱🚨 USING — hd8 — deploy and verify native agent — ~2 min") == 1
    assert output.count("🟢📱🟢 FREE — hd8 — native-agent rollout interaction complete") == 1


def test_default_dry_run_uses_shared_eligible_targets(monkeypatch, capsys) -> None:
    monkeypatch.setattr(rollout, "resolve_hosts", lambda hosts, **_kwargs: ["s24", "hd8"])

    assert rollout.main(["--dry-run"]) == 0
    assert capsys.readouterr().out.strip() == "rollout.py targets: s24, hd8"


def test_run_validates_cmd_and_timeout() -> None:
    for bad_timeout in (0, -1, float("nan"), float("inf"), float("-inf"), True, False, "10", None, 10**400):
        with pytest.raises(ValueError, match="timeout"):
            rollout._run(["echo", "ok"], timeout=bad_timeout)
    with pytest.raises(ValueError, match="command"):
        rollout._run([])
    with pytest.raises(ValueError, match="NUL"):
        rollout._run(["echo", "a\x00b"])


def test_run_uses_devnull_replace_and_sanitizes_output(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_subprocess_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured.update(kwargs)
        return SimpleNamespace(
            args=cmd,
            returncode=0,
            stdout="\x1b[31mhttps://u:p/w@example.com/path\x1b[0m\x1b]0;title\x07\x1bP1$r\x1b\\\u202e\r\n",
            stderr="\x1berr\u2028\u2029\ud800 https://example.com:8443/@alice/post\n",
        )

    monkeypatch.setattr(rollout.subprocess, "run", fake_subprocess_run)

    proc = rollout._run(["echo", "hi"], timeout=12.5)
    assert captured["stdin"] is rollout.subprocess.DEVNULL
    assert captured["errors"] == "replace"
    assert captured["timeout"] == 12.5
    assert captured["capture_output"] is True
    assert captured["text"] is True
    assert proc.stdout == "https://***@example.com/path\n"
    assert proc.stderr == "err https://example.com:8443/@alice/post\n"


def test_sanitize_text_strips_ansi_unicode_and_redacts_url_creds() -> None:
    raw = (
        "\x1b[1;32mgreen\x1b[0m "
        "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\ "
        "\x1bXhidden\x1b\\ "
        "\x1bcreset "
        "\u200b\u202e\u2028\u2029\ud800\x07"
        "https://user:pa\u200b/ss@host.example:8443/api "
        "https://user:p@ss@host2.example/repo "
        "https://token@host3.example/x "
        "https://example.com/@alice/post "
        "https://example.com:8443/@bob/status "
        "https://example.com/dir/@carol"
    )
    cleaned = rollout._sanitize_text(raw)
    assert "\x1b" not in cleaned
    assert "\u200b" not in cleaned
    assert "\u202e" not in cleaned
    assert "\u2028" not in cleaned
    assert "\u2029" not in cleaned
    assert "\ud800" not in cleaned
    assert "\x07" not in cleaned
    assert "pa/ss" not in cleaned
    assert "p@ss" not in cleaned
    assert "token@" not in cleaned
    assert "https://***@host.example:8443/api" in cleaned
    assert "https://***@host2.example/repo" in cleaned
    assert "https://***@host3.example/x" in cleaned
    assert "https://example.com/@alice/post" in cleaned
    assert "https://example.com:8443/@bob/status" in cleaned
    assert "https://example.com/dir/@carol" in cleaned
    assert "hidden" not in cleaned
    assert "evil.example" not in cleaned


def test_input_validation_rejects_unsafe_idents_and_packages() -> None:
    for valid in (
        "s24",
        "oneui-device",
        "100.64.0.1:5555",
        "adb-EXAMPLE-abc._adb-tls-connect._tcp.",
        "emulator-5554",
    ):
        assert rollout._validate_ident(valid, "serial") == valid

    for bad in (
        "",
        "-s",
        "--help",
        "a\x00b",
        "a b",
        "a\nb",
        "a;id",
        "a|id",
        "a&id",
        "$(id)",
        "`id`",
        "a'b",
        'a"b',
        "a[0]",
        "a/b",
        "a..b",
        "a\u202eb",
        "a\u200bb",
        "a\u2028b",
        "a\ud800b",
        "a" * 257,
    ):
        with pytest.raises(ValueError):
            rollout._validate_ident(bad, "serial")
        with pytest.raises(ValueError):
            rollout.resolve_serial(bad)
        with pytest.raises(ValueError):
            rollout.rollout_one(bad, "serial")

    for bad_pkg in ("", "-pkg", "org..agent", "org.agent;id", "org.agent/foo", "a" * 129, "org\u202e.agent"):
        with pytest.raises(ValueError):
            rollout.enforce_single_variant("serial", bad_pkg)


def test_resolve_serial_rejects_invalid_resolved_serial_and_bad_ipv4(monkeypatch, capsys) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(rollout, "_run", lambda cmd, timeout=120, env=None: calls.append(cmd))
    monkeypatch.setattr(rollout.dev, "resolve_adb", lambda _alias: "bad;id")

    assert rollout.resolve_serial("999.999.999.999:5555") is None
    assert calls == []
    assert "invalid serial" in capsys.readouterr().out

    monkeypatch.setattr(rollout.dev, "resolve_adb", lambda _alias: (_ for _ in ()).throw(RuntimeError("\x1b[31mboom")))
    assert rollout.resolve_serial("s24") is None
    out = capsys.readouterr().out
    assert "boom" in out
    assert "\x1b" not in out


def test_enforce_single_variant_quotes_packages_and_sanitizes_warn(monkeypatch, capsys) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd, timeout=120, env=None):
        calls.append(cmd)
        if "pm path" in cmd[-1]:
            return SimpleNamespace(returncode=0, stdout="package:/data/app/base.apk\n", stderr="")
        if "pm uninstall" in cmd[-1]:
            return SimpleNamespace(returncode=1, stdout="", stderr="\x1b[31mhttps://u:p/w@h/x fail\x1b[0m")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(rollout, "_run", fake_run)
    rollout.enforce_single_variant("serial", "org.stayturgid.agent.debug")
    assert calls[0] == ["adb", "-s", "serial", "shell", "pm path org.stayturgid.agent"]
    assert calls[1] == ["adb", "-s", "serial", "shell", "am force-stop org.stayturgid.agent"]
    assert calls[2] == ["adb", "-s", "serial", "shell", "pm uninstall org.stayturgid.agent"]
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "https://***@h/x fail" in out


def test_pids_enforces_ascii_length_positive_dedupe_and_bound() -> None:
    assert rollout._pids("0 000 \u0661\u0662\u0663 \u00b2 0123 123 456") == ["123", "456"]
    assert rollout._pids("9" * 4301 + " 42 " + "1" * 11) == ["42"]
    many = " ".join(str(i) for i in range(1, 200))
    assert rollout._pids(many) == [str(i) for i in range(1, 65)]


def test_ensure_apk_rejects_symlinks_fifo_dir_and_parent_traversal(tmp_path, monkeypatch) -> None:
    real_apk = tmp_path / "real.apk"
    real_apk.write_bytes(b"apk")

    def fail_run(*_args, **_kwargs):
        raise AssertionError("build must not run for unsafe APK paths")

    monkeypatch.setattr(rollout, "_run", fail_run)

    sym_apk = tmp_path / "link.apk"
    sym_apk.symlink_to(real_apk)
    monkeypatch.setattr(rollout, "APK", sym_apk)
    with pytest.raises(ValueError, match="symlinked APK"):
        rollout.ensure_apk()

    dangling_apk = tmp_path / "dangling.apk"
    dangling_apk.symlink_to(tmp_path / "missing.apk")
    monkeypatch.setattr(rollout, "APK", dangling_apk)
    with pytest.raises(ValueError, match="symlinked APK"):
        rollout.ensure_apk()

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "app-debug.apk").write_bytes(b"apk")
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    monkeypatch.setattr(rollout, "APK", sym_dir / "app-debug.apk")
    with pytest.raises(ValueError, match="symlinked or non-directory"):
        rollout.ensure_apk()

    fifo_apk = tmp_path / "fifo.apk"
    rollout.os.mkfifo(fifo_apk)
    monkeypatch.setattr(rollout, "APK", fifo_apk)
    with pytest.raises(ValueError, match="not a regular file"):
        rollout.ensure_apk()

    monkeypatch.setattr(rollout, "APK", real_dir)
    with pytest.raises(ValueError, match="not a regular file|directory"):
        rollout.ensure_apk()

    monkeypatch.setattr(rollout, "APK", tmp_path / "real_dir" / ".." / "real.apk")
    with pytest.raises(ValueError, match="parent traversal"):
        rollout.ensure_apk()


def test_ensure_apk_allows_darwin_root_var_symlink_only(monkeypatch) -> None:
    import errno
    import stat

    orig_open = rollout.os.open
    orig_lstat = rollout.os.lstat
    orig_fstat = rollout.os.fstat
    orig_readlink = rollout.os.readlink
    orig_close = rollout.os.close

    root_fd, priv_fd, var_fd, file_fd = 100, 101, 102, 103
    closed: list[int] = []

    def fake_open(path, flags, dir_fd=None):
        if path == "/" and dir_fd is None:
            return root_fd
        if path == "var" and dir_fd == root_fd:
            raise OSError(errno.ELOOP, "symlink")
        if path == "private" and dir_fd == root_fd:
            return priv_fd
        if path == "var" and dir_fd == priv_fd:
            return var_fd
        if path == "app-debug.apk" and dir_fd == var_fd:
            return file_fd
        return orig_open(path, flags) if dir_fd is None else orig_open(path, flags, dir_fd=dir_fd)

    def fake_lstat(path, dir_fd=None):
        if path == "var" and dir_fd == root_fd:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        return orig_lstat(path) if dir_fd is None else orig_lstat(path, dir_fd=dir_fd)

    def fake_readlink(path, dir_fd=None):
        if path == "var" and dir_fd == root_fd:
            return "private/var"
        return orig_readlink(path) if dir_fd is None else orig_readlink(path, dir_fd=dir_fd)

    def fake_fstat(fd):
        if fd == priv_fd:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        if fd == file_fd:
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=501)
        return orig_fstat(fd)

    def fake_close(fd):
        if fd in (root_fd, priv_fd, var_fd, file_fd):
            closed.append(fd)
            return
        orig_close(fd)

    monkeypatch.setattr(rollout.os, "open", fake_open)
    monkeypatch.setattr(rollout.os, "lstat", fake_lstat)
    monkeypatch.setattr(rollout.os, "readlink", fake_readlink)
    monkeypatch.setattr(rollout.os, "fstat", fake_fstat)
    monkeypatch.setattr(rollout.os, "close", fake_close)
    monkeypatch.setattr(rollout, "APK", Path("/var/app-debug.apk"))

    monkeypatch.setattr(rollout.sys, "platform", "linux")
    with pytest.raises(ValueError, match="symlinked"):
        rollout.ensure_apk()

    closed.clear()
    monkeypatch.setattr(rollout.sys, "platform", "darwin")
    assert rollout.ensure_apk() == Path("/var/app-debug.apk")
    assert set(closed) == {root_fd, priv_fd, var_fd, file_fd}


def test_ensure_apk_sanitizes_build_failure_output(tmp_path, monkeypatch, capsys) -> None:
    apk = tmp_path / "app-debug.apk"
    seen: dict[str, object] = {}

    def fake_run(cmd, timeout=120, env=None):
        seen["timeout"] = timeout
        return SimpleNamespace(returncode=1, stdout="\x1b[31mhttps://u:p/w@h/fail\x1b[0m", stderr="")

    monkeypatch.setattr(rollout, "APK", apk)
    monkeypatch.setattr(rollout, "_run", fake_run)

    with pytest.raises(SystemExit, match="assemble failed"):
        rollout.ensure_apk()
    assert seen["timeout"] == 600
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "https://***@h/fail" in err


def test_rollout_one_sanitizes_diagnostics_and_handles_blank_grant_output(tmp_path, monkeypatch, capsys) -> None:
    apk = tmp_path / "app-debug.apk"
    apk.write_bytes(b"apk")
    monkeypatch.setattr(rollout, "APK", apk)
    monkeypatch.setattr(rollout.time, "sleep", lambda _seconds: None)

    def fake_run(cmd, timeout=120, env=None):
        if cmd[-1] == "get-state":
            return SimpleNamespace(returncode=0, stdout="device\n", stderr="")
        if "pm path" in cmd[-1]:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if "install" in cmd:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if str(rollout.GRANT) in cmd:
            return SimpleNamespace(returncode=0, stdout="   \n", stderr="")
        if "pgrep" in cmd[-1]:
            return SimpleNamespace(returncode=0, stdout="99\n", stderr="")
        if "userservice" in cmd[-1] and "pidof" in cmd[-1]:
            return SimpleNamespace(returncode=0, stdout="202\n", stderr="")
        if str(rollout.START) in cmd:
            return SimpleNamespace(returncode=0, stdout="\x1b[32mhttps://u:p/w@h/start\x1b[0m\n", stderr="")
        if "pidof" in cmd[-1]:
            return SimpleNamespace(returncode=0, stdout="101\n", stderr="")
        if "dumpsys package" in cmd[-1]:
            return SimpleNamespace(returncode=0, stdout="  versionName=\x1b[31m1.2.3\x1b[0m\n", stderr="")
        if "tail -3" in cmd[-1]:
            return SimpleNamespace(
                returncode=0,
                stdout="\x1b[33m[agent] STATUS tailscale_policy=ok https://u:p/w@h/log\x1b[0m\n",
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(rollout, "_run", fake_run)
    assert rollout.rollout_one("s24", "serial") is True
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "rc=0" in out
    assert "https://***@h/start" in out
    assert "versionName=1.2.3" in out
    assert "https://***@h/log" in out


def test_main_handles_interrupt_timeout_oserror_and_invalid_targets(monkeypatch, capsys) -> None:
    monkeypatch.setattr(rollout, "resolve_hosts", lambda *_a, **_kw: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert rollout.main([]) == 130
    assert "interrupted" in capsys.readouterr().err

    monkeypatch.setattr(
        rollout,
        "resolve_serial",
        lambda _target: (_ for _ in ()).throw(
            rollout.subprocess.TimeoutExpired(["adb", "https://u:p/w@h/x", "\x1b[31m"], 15)
        ),
    )
    assert rollout.main(["--serial", "s24"]) == 1
    err = capsys.readouterr().err
    assert "timed out" in err
    assert "\x1b" not in err
    assert "https://***@h/x" in err

    monkeypatch.setattr(rollout, "resolve_serial", lambda _target: (_ for _ in ()).throw(OSError("\x1b[31mno adb")))
    assert rollout.main(["--serial", "s24"]) == 1
    err = capsys.readouterr().err
    assert "no adb" in err
    assert "\x1b" not in err

    called = False

    def unexpected_resolve(_target):
        nonlocal called
        called = True
        return "serial"

    monkeypatch.setattr(rollout, "resolve_serial", unexpected_resolve)
    assert rollout.main(["--serial", "bad;id"]) == 1
    assert called is False
    assert "invalid" in capsys.readouterr().err

    monkeypatch.setattr(rollout, "resolve_serial", lambda target: target)
    monkeypatch.setattr(rollout, "ensure_apk", lambda: Path("app-debug.apk"))
    monkeypatch.setattr(rollout, "rollout_one", lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert rollout.main(["--serial", "s24"]) == 130
    assert "interrupted" in capsys.readouterr().err
