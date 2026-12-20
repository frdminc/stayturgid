import json
import threading
import time

import ui_guard


def _wait_for_state(path):
    for _ in range(100):
        if path.is_file():
            try:
                return json.loads(path.read_text())
            except json.JSONDecodeError:
                pass
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for valid state in {path}")


def test_ui_guard_allow(monkeypatch):
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "1")
    assert ui_guard.check_ui_guard("test_host", "test_action", "test message") is True


def test_ui_guard_block_and_done(monkeypatch, tmp_path):
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")

    # Override get_state_file to write to our tmp directory
    state_file = tmp_path / "pending_ui.json"
    monkeypatch.setattr(ui_guard, "get_state_file", lambda: state_file)

    # We will run check_ui_guard in a separate thread so it blocks
    result = []

    def run_guard():
        res = ui_guard.check_ui_guard("test_host", "test_action", "test message")
        result.append(res)

    t = threading.Thread(target=run_guard, daemon=True)
    t.start()

    try:
        data = _wait_for_state(state_file)
        assert data["host"] == "test_host"
        assert data["status"] == "pending"

        # Now simulate user clicking "Done" on the dashboard
        data["status"] = "done"
        state_file.write_text(json.dumps(data))
    finally:
        if t.is_alive():
            state_file.write_text(json.dumps({"status": "done"}))
            t.join(timeout=5)

    assert not t.is_alive()
    assert result == [True]
    assert not state_file.is_file()  # Cleaned up


def test_ui_guard_block_and_detect(monkeypatch, tmp_path):
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")

    state_file = tmp_path / "pending_ui.json"
    monkeypatch.setattr(ui_guard, "get_state_file", lambda: state_file)

    # Detect function that returns True after a bit
    state = {"detected": False}

    def detect_fn():
        return state["detected"]

    result = []

    def run_guard():
        res = ui_guard.check_ui_guard("test_host", "test_action", "test message", detect_fn=detect_fn)
        result.append(res)

    t = threading.Thread(target=run_guard, daemon=True)
    t.start()

    try:
        _wait_for_state(state_file)
    finally:
        # Simulate action completed, including assertion-failure cleanup.
        state["detected"] = True
        t.join(timeout=5)

    assert not t.is_alive()
    assert result == [True]
    assert not state_file.is_file()


def test_ui_guard_sanitizes_stderr_log_and_state(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")
    state_file = tmp_path / "pending_ui.json"
    monkeypatch.setattr(ui_guard, "get_state_file", lambda: state_file)

    logged = []
    monkeypatch.setattr(ui_guard, "log", lambda fname, level, msg: logged.append((fname, level, msg)))

    captured_state = {}

    def detect_fn():
        captured_state.update(json.loads(state_file.read_text(encoding="utf-8")))
        return True

    raw_host = "bad\x1b[31m\nhost\x00\x7f\x85\x9f\tname"
    raw_action = "ACT\r\nION\x07\x80"
    raw_message = "step1\nstep2\r\n  \x1b[1mbold\x1b[0m\x9f"

    result = ui_guard.check_ui_guard(raw_host, raw_action, raw_message, detect_fn=detect_fn)
    assert result is True

    expected_host = "bad[31m host name"
    expected_action = "ACT ION"
    expected_message = "step1 step2 [1mbold[0m"

    assert captured_state["host"] == expected_host
    assert captured_state["action_type"] == expected_action
    assert captured_state["message"] == expected_message
    assert set(captured_state.keys()) == {
        "host",
        "action_type",
        "message",
        "started_at",
        "started_at_str",
        "status",
    }

    assert len(logged) == 1
    assert logged[0][0] == "errors.log"
    assert logged[0][2] == f"UI_AUTOMATION_GATED: {expected_host} blocked on {expected_action}. {expected_message}"

    err = capsys.readouterr().err
    for ch in ("\x1b", "\x00", "\x07", "\x7f", "\x80", "\x85", "\x9f", "\r", "\t"):
        assert ch not in err
    assert f"MANUAL ACTION REQUIRED on {expected_host} ({expected_action}):\n{expected_message}\n" in err


def test_ui_guard_atomic_state_write_mode_and_no_tmp(monkeypatch, tmp_path):
    import stat

    import pytest

    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")
    state_file = tmp_path / "state" / "pending_ui.json"
    monkeypatch.setattr(ui_guard, "get_state_file", lambda: state_file)
    monkeypatch.setattr(ui_guard, "log", lambda *args: None)

    seen_mode = None
    seen_files = []

    def detect_fn():
        nonlocal seen_mode, seen_files
        seen_mode = stat.S_IMODE(state_file.stat().st_mode)
        seen_files = [p.name for p in state_file.parent.iterdir()]
        return True

    assert ui_guard.check_ui_guard("h", "a", "m", detect_fn=detect_fn) is True
    assert seen_mode == 0o600
    assert seen_files == ["pending_ui.json"]
    assert not state_file.exists()

    # Non-finite values are rejected before leaving any temporary file behind.
    with pytest.raises(ValueError):
        ui_guard._write_state_atomic(state_file, {"started_at": float("nan")})
    assert list(state_file.parent.iterdir()) == []


def test_ui_guard_symlink_refusal_write_read_cleanup(monkeypatch, tmp_path, capsys):
    import pytest

    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")
    monkeypatch.setattr(ui_guard, "log", lambda *args: None)

    target = tmp_path / "target.json"
    original = json.dumps({"status": "done"})
    target.write_text(original, encoding="utf-8")

    link = tmp_path / "pending_ui.json"
    link.symlink_to(target)

    assert ui_guard._read_state_status(link) == "pending"

    with pytest.raises(OSError):
        ui_guard._write_state_atomic(link, {"status": "pending"})
    assert target.read_text(encoding="utf-8") == original
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]

    monkeypatch.setattr(ui_guard, "get_state_file", lambda: link)
    result = ui_guard.check_ui_guard(
        "h",
        "a",
        "m",
        poll_interval=0.01,
        max_wait_seconds=0.03,
    )
    assert result is False
    assert link.is_symlink()
    assert target.read_text(encoding="utf-8") == original
    err = capsys.readouterr().err
    assert "WARN: failed to write state file" in err
    assert "Timed out waiting for human UI action" in err


def test_ui_guard_read_state_rejects_bad_inputs(tmp_path):
    import os

    oversized = tmp_path / "oversized.json"
    pad = "x" * (ui_guard._MAX_STATE_BYTES + 10)
    oversized.write_text(json.dumps({"status": "done", "pad": pad}), encoding="utf-8")
    assert ui_guard._read_state_status(oversized) == "pending"

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-json", encoding="utf-8")
    assert ui_guard._read_state_status(corrupt) == "pending"

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe")
    assert ui_guard._read_state_status(bad_utf8) == "pending"

    nested = tmp_path / "nested.json"
    nested.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
    assert ui_guard._read_state_status(nested) == "pending"

    for idx, payload in enumerate(
        (
            ["done"],
            "done",
            123,
            None,
            {},
            {"status": 123},
            {"status": None},
            {"status": True},
        )
    ):
        p = tmp_path / f"nondict_{idx}.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        assert ui_guard._read_state_status(p) == "pending"

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo.json"
        os.mkfifo(fifo)
        assert ui_guard._read_state_status(fifo) == "pending"

    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps({"status": "done"}), encoding="utf-8")
    assert ui_guard._read_state_status(valid) == "done"


def test_ui_guard_max_wait_timeout_cleans_state(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")
    state_file = tmp_path / "pending_ui.json"
    monkeypatch.setattr(ui_guard, "get_state_file", lambda: state_file)
    monkeypatch.setattr(ui_guard, "log", lambda *args: None)

    result = ui_guard.check_ui_guard(
        "h\x1b[31m",
        "act\n",
        "wait",
        poll_interval=0.01,
        max_wait_seconds=0.03,
    )
    assert result is False
    assert not state_file.exists()
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "Timed out waiting for human UI action on h[31m (act)" in err


def test_ui_guard_invalid_timing_params(monkeypatch):
    import pytest

    bad_values = [
        True,
        False,
        0,
        0.0,
        -1,
        -0.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
        "2.0",
        1 + 2j,
    ]
    # Validate before STAYTURGID_ALLOW_UI_AUTOMATION fast path.
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "1")
    for bad in bad_values + [ui_guard._MAX_POLL_INTERVAL + 0.1]:
        with pytest.raises(ValueError):
            ui_guard.check_ui_guard("h", "a", "m", poll_interval=bad)
    for bad in bad_values + [ui_guard._MAX_WAIT_SECONDS + 0.1]:
        with pytest.raises(ValueError):
            ui_guard.check_ui_guard("h", "a", "m", max_wait_seconds=bad)


def test_ui_guard_monotonic_clock_immunity(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")
    state_file = tmp_path / "pending_ui.json"
    monkeypatch.setattr(ui_guard, "get_state_file", lambda: state_file)
    monkeypatch.setattr(ui_guard, "log", lambda *args: None)

    wall_times = iter([1000.0, 100.0, 50.0])
    mono_times = iter([50.0, 52.0, 55.0])
    sleeps = []

    monkeypatch.setattr(ui_guard.time, "time", lambda: next(wall_times, 50.0))
    monkeypatch.setattr(ui_guard.time, "monotonic", lambda: next(mono_times, 55.0))
    monkeypatch.setattr(ui_guard.time, "sleep", lambda s: sleeps.append(s))

    result = ui_guard.check_ui_guard(
        "h",
        "a",
        "m",
        poll_interval=2.0,
        max_wait_seconds=5.0,
    )
    assert result is False
    assert sleeps == [2.0]
    assert not state_file.exists()
    err = capsys.readouterr().err
    assert "2s elapsed" in err
    assert "after 5s." in err
    assert "-900s" not in err


def test_ui_guard_detect_fn_exception_does_not_break_loop(monkeypatch, tmp_path):
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")
    state_file = tmp_path / "pending_ui.json"
    monkeypatch.setattr(ui_guard, "get_state_file", lambda: state_file)
    monkeypatch.setattr(ui_guard, "log", lambda *args: None)

    calls = 0

    def flaky_detect():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("boom")
        return True

    result = ui_guard.check_ui_guard(
        "h",
        "a",
        "m",
        detect_fn=flaky_detect,
        poll_interval=0.01,
        max_wait_seconds=2.0,
    )
    assert result is True
    assert calls == 2
    assert not state_file.exists()


def test_get_state_file_and_fallback_log_when_home_fails(monkeypatch, tmp_path):
    import stat
    from pathlib import Path

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ui_guard, "is_android", lambda: False)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: (_ for _ in ()).throw(RuntimeError("no home"))))
    monkeypatch.setenv("STAYTURGID_ALLOW_UI_AUTOMATION", "0")
    monkeypatch.setattr(ui_guard, "log", None)

    expected_state = Path(".config/stayturgid/state/pending_ui.json")
    assert ui_guard.get_state_file() == expected_state

    assert ui_guard.check_ui_guard("h\n", "a\x1b[0m", "m\r\nx", detect_fn=lambda: True) is True

    err_log = tmp_path / ".config" / "stayturgid" / "logs" / "errors.log"
    assert err_log.is_file()
    assert stat.S_IMODE(err_log.stat().st_mode) == 0o600
    content = err_log.read_text(encoding="utf-8")
    assert "\x1b" not in content
    assert "\r" not in content
    assert "UI_AUTOMATION_GATED: h blocked on a[0m. m x" in content

    # Symlink errors.log is refused without modifying the target.
    target = tmp_path / "target.log"
    target.write_text("keep\n", encoding="utf-8")
    err_log.unlink()
    err_log.symlink_to(target)
    ui_guard._append_error_log(err_log, "should not land\n")
    assert target.read_text(encoding="utf-8") == "keep\n"


def test_ui_guard_read_state_rejects_duplicate_json_keys(tmp_path):
    dup_top = tmp_path / "dup_top.json"
    dup_top.write_text('{"status": "pending", "status": "done"}', encoding="utf-8")
    assert ui_guard._read_state_status(dup_top) == "pending"

    dup_nested = tmp_path / "dup_nested.json"
    dup_nested.write_text('{"status": "done", "meta": {"a": 1, "a": 2}}', encoding="utf-8")
    assert ui_guard._read_state_status(dup_nested) == "pending"


def test_append_error_log_refuses_fifo_without_blocking_or_writing(monkeypatch, tmp_path):
    import os

    if not hasattr(os, "mkfifo"):
        return

    fifo = tmp_path / "errors.log"
    os.mkfifo(fifo)

    seen_flags = []
    orig_open = os.open

    def spy_open(path, flags, mode=0o777, *args, **kwargs):
        if str(path) == str(fifo) and (flags & os.O_WRONLY):
            seen_flags.append(flags)
        return orig_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)

    # No reader attached: must fail fast with ENXIO via O_NONBLOCK instead of blocking.
    ui_guard._append_error_log(fifo, "should not block\n")
    assert seen_flags
    if hasattr(os, "O_NONBLOCK"):
        assert seen_flags[-1] & os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        assert seen_flags[-1] & os.O_NOFOLLOW

    # Reader attached: fstat S_ISREG check must close the fd without writing data.
    reader_fd = orig_open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    closed_fds = []
    orig_close = os.close

    def spy_close(fd):
        closed_fds.append(fd)
        return orig_close(fd)

    monkeypatch.setattr(os, "close", spy_close)
    try:
        ui_guard._append_error_log(fifo, "should not land\n")
        assert os.read(reader_fd, 1024) == b""
        assert closed_fds
    finally:
        orig_close(reader_fd)


def test_safe_home_config_rejects_unset_empty_and_whitespace_home(monkeypatch):
    from pathlib import Path

    monkeypatch.setattr(ui_guard, "is_android", lambda: False)
    expected = Path(".config/stayturgid/state/pending_ui.json")

    monkeypatch.delenv("HOME", raising=False)
    assert ui_guard._safe_home_config("state/pending_ui.json") == expected
    assert ui_guard.get_state_file() == expected

    for bad_home in ("", "   ", "\t\n"):
        monkeypatch.setenv("HOME", bad_home)
        result = ui_guard._safe_home_config("state/pending_ui.json")
        assert result == expected
        assert not result.is_absolute()
        assert ui_guard.get_state_file() == expected
