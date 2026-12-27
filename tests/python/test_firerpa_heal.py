import sys
import types

# firerpa_heal.py hard-requires the real lamda-client hardware SDK at import
# time (sys.exit(1) on ImportError) -- not installed in CI/dev. Stub it so
# main()'s pure alias-resolution logic can be exercised without the package,
# then remove the stub again once the import completes: firerpa_heal.py only
# needs `lamda.client.Device` at its own import time (it caches what it needs
# into its own module namespace), and leaving a fake `lamda` package sitting
# in sys.modules for the rest of the pytest process could shadow a real
# import elsewhere.
_injected_lamda = "lamda" not in sys.modules
if _injected_lamda:
    _lamda_pkg = types.ModuleType("lamda")
    _lamda_client = types.ModuleType("lamda.client")
    # setattr: ModuleType has no declared Device/client attributes for mypy.
    setattr(_lamda_client, "Device", object)
    setattr(_lamda_pkg, "client", _lamda_client)
    sys.modules["lamda"] = _lamda_pkg
    sys.modules["lamda.client"] = _lamda_client

try:
    from control.bin import firerpa_heal  # noqa: E402
finally:
    if _injected_lamda:
        sys.modules.pop("lamda", None)
        sys.modules.pop("lamda.client", None)

from control.lib.firerpa_fleet import FirerpaTarget  # noqa: E402


def test_main_logs_expected_when_recovery_mode_explains_unreachable(monkeypatch):
    """A device whose inventory declares firerpa_recovery_mode:
    control-node-adb is expected to show FIRERPA as unreachable (Fire OS
    blocks Termux's own shell_data_file execution there; Mac ADB supplies
    UID 2000 instead) -- confirmed real for hd8 2026-08-02. This must be
    driven by the inventory-derived field, not a hardcoded alias, so any
    other host declared the same way gets the same "expected" annotation."""
    calls: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: calls.append((level, msg)))
    monkeypatch.setattr(firerpa_heal, "trim_log", lambda *a, **k: None)
    monkeypatch.setattr(firerpa_heal, "heal_device", lambda ip, port: {"firerpa": "unreachable"})
    target = FirerpaTarget(alias="hd8", ip="1.2.3.4", enabled=True, recovery_mode="control-node-adb")
    monkeypatch.setattr("control.lib.firerpa_fleet.get_fleet", lambda: [target])

    rc = firerpa_heal.main(["--all"])

    assert rc == 1
    assert any("expected" in msg and "hd8" in msg for _level, msg in calls)


def test_main_does_not_suppress_for_a_different_alias_with_expected_recovery_mode(monkeypatch):
    """The suppression must follow recovery_mode, not a hardcoded alias --
    an alias other than "hd8" with the same declared recovery_mode still
    gets the "expected" annotation."""
    calls: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: calls.append((level, msg)))
    monkeypatch.setattr(firerpa_heal, "trim_log", lambda *a, **k: None)
    monkeypatch.setattr(firerpa_heal, "heal_device", lambda ip, port: {"firerpa": "unreachable"})
    target = FirerpaTarget(alias="some-other-device", ip="9.9.9.9", enabled=True, recovery_mode="control-node-adb")
    monkeypatch.setattr("control.lib.firerpa_fleet.get_fleet", lambda: [target])

    rc = firerpa_heal.main(["--all"])

    assert rc == 1
    assert any("expected" in msg and "some-other-device" in msg for _level, msg in calls)


def test_main_does_not_suppress_for_normal_unreachable(monkeypatch):
    """A device with no special recovery_mode gets no "expected" annotation
    when FIRERPA is unreachable -- this is a real outage, not documented
    inventory-declared behavior."""
    calls: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: calls.append((level, msg)))
    monkeypatch.setattr(firerpa_heal, "trim_log", lambda *a, **k: None)
    monkeypatch.setattr(firerpa_heal, "heal_device", lambda ip, port: {"firerpa": "unreachable"})
    target = FirerpaTarget(alias="s24", ip="5.6.7.8", enabled=True, recovery_mode="none")
    monkeypatch.setattr("control.lib.firerpa_fleet.get_fleet", lambda: [target])

    rc = firerpa_heal.main(["--all"])

    assert rc == 1
    assert calls == []


def test_restart_shizuku_withheld_reply_is_not_a_failure(monkeypatch):
    sent = []
    logs = []
    monkeypatch.setattr(firerpa_heal, "is_shizuku_alive", lambda _d: False)
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))
    monkeypatch.setattr(firerpa_heal.time, "sleep", lambda _s: None)

    def exec_stdout(_d, cmd, timeout=5):
        sent.append(cmd)
        return 'Broadcast completed: result=4, data="AUTH_UNANSWERED"'

    monkeypatch.setattr(firerpa_heal, "_exec_stdout", exec_stdout)
    assert firerpa_heal.restart_shizuku(object()) == "withheld"
    assert len(sent) == 1 and "force" not in sent[0]
    assert logs == []


def test_shizuku_start_withheld_detection():
    assert firerpa_heal.shizuku_start_withheld("Broadcast completed: result=4")
    assert firerpa_heal.shizuku_start_withheld('Broadcast completed: result=0, data="AUTH_UNANSWERED"')
    assert not firerpa_heal.shizuku_start_withheld("Broadcast completed: result=0")
    assert not firerpa_heal.shizuku_start_withheld("Broadcast completed: result=40")


def test_note_shizuku_auth_logs_once_per_change(monkeypatch, tmp_path):
    logs = []
    monkeypatch.setattr(firerpa_heal, "LOG_ROOT", str(tmp_path))
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))
    firerpa_heal.note_shizuku_auth("fireos-device", False)
    firerpa_heal.note_shizuku_auth("fireos-device", True)
    firerpa_heal.note_shizuku_auth("fireos-device", True)
    assert logs == [(firerpa_heal.WARNING, "fireos-device: " + firerpa_heal.SHIZUKU_START_WITHHELD_MSG)]
    firerpa_heal.note_shizuku_auth("fireos-device", False)
    assert len(logs) == 2 and logs[1][0] == firerpa_heal.NOTICE


def test_heal_device_returns_unreachable_when_server_info_raises(monkeypatch):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))
    monkeypatch.setattr(firerpa_heal, "certificate_path", lambda: None)

    class _UnreachableDevice:
        def __init__(self, host, port=65000, certificate=None):
            pass

        def server_info(self):
            raise RuntimeError("UNAVAILABLE")

    monkeypatch.setattr(firerpa_heal, "Device", _UnreachableDevice)

    result = firerpa_heal.heal_device("1.2.3.4", 65000)

    assert result == {"firerpa": "unreachable", "error": "UNAVAILABLE"}
    assert logs == [(firerpa_heal.ERR, "Cannot connect to FIRERPA on 1.2.3.4:65000: UNAVAILABLE")]


def test_heal_device_returns_unreachable_when_device_init_raises(monkeypatch):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))
    monkeypatch.setattr(firerpa_heal, "certificate_path", lambda: None)

    def _boom(host, port=65000, certificate=None):
        raise RuntimeError("dial tcp failed")

    monkeypatch.setattr(firerpa_heal, "Device", _boom)

    result = firerpa_heal.heal_device("5.6.7.8", 65001)

    assert result == {"firerpa": "unreachable", "error": "dial tcp failed"}
    assert logs == [(firerpa_heal.ERR, "Cannot connect to FIRERPA on 5.6.7.8:65001: dial tcp failed")]


def test_main_marks_control_node_adb_expected_when_server_info_raises(monkeypatch):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))
    monkeypatch.setattr(firerpa_heal, "trim_log", lambda *a, **k: None)
    monkeypatch.setattr(firerpa_heal, "certificate_path", lambda: None)

    class _UnreachableDevice:
        def __init__(self, host, port=65000, certificate=None):
            pass

        def server_info(self):
            raise RuntimeError("UNAVAILABLE")

    monkeypatch.setattr(firerpa_heal, "Device", _UnreachableDevice)
    target = FirerpaTarget(alias="hd8", ip="1.2.3.4", enabled=True, recovery_mode="control-node-adb")
    monkeypatch.setattr("control.lib.firerpa_fleet.get_fleet", lambda: [target])

    rc = firerpa_heal.main(["--all"])

    assert rc == 1
    assert any(
        level == firerpa_heal.INFO and "expected, recovery_mode=control-node-adb" in msg and "hd8" in msg
        for level, msg in logs
    )
    assert not any("heal error" in msg for _level, msg in logs)


def test_note_shizuku_auth_writes_atomically_and_preserves_host_filenames(monkeypatch, tmp_path):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "LOG_ROOT", str(tmp_path))
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))
    replace_calls: list[tuple[str, str]] = []
    real_replace = firerpa_heal.os.replace

    def _recording_replace(src, dst):
        replace_calls.append((src, dst))
        return real_replace(src, dst)

    monkeypatch.setattr(firerpa_heal.os, "replace", _recording_replace)

    state_dir = tmp_path / "state" / "firerpa-heal"
    hosts = ["s24", "100.64.0.1", "[::1]"]
    for host in hosts:
        firerpa_heal.note_shizuku_auth(host, True)
        firerpa_heal.note_shizuku_auth(host, True)
        assert (state_dir / f"{host}.shizuku-auth").read_text() == "unanswered"

    assert len(replace_calls) == len(hosts)
    for src, dst in replace_calls:
        assert firerpa_heal.os.path.dirname(src) == str(state_dir)
        assert dst.startswith(str(state_dir) + firerpa_heal.os.sep)
        assert not firerpa_heal.os.path.exists(src)
    assert sorted(p.name for p in state_dir.iterdir()) == sorted(f"{h}.shizuku-auth" for h in hosts)
    assert len(logs) == len(hosts)

    for host in hosts:
        firerpa_heal.note_shizuku_auth(host, False)
        assert (state_dir / f"{host}.shizuku-auth").read_text() == "ok"
    assert sorted(p.name for p in state_dir.iterdir()) == sorted(f"{h}.shizuku-auth" for h in hosts)
    assert len(logs) == len(hosts) * 2
    assert all(level == firerpa_heal.NOTICE for level, _msg in logs[len(hosts) :])


def test_note_shizuku_auth_cleans_up_temp_file_on_replace_oserror(monkeypatch, tmp_path):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "LOG_ROOT", str(tmp_path))
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))

    def _fail_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(firerpa_heal.os, "replace", _fail_replace)

    firerpa_heal.note_shizuku_auth("s24", True)

    state_dir = tmp_path / "state" / "firerpa-heal"
    assert state_dir.is_dir()
    assert list(state_dir.iterdir()) == []
    assert logs == [(firerpa_heal.WARNING, "s24: " + firerpa_heal.SHIZUKU_START_WITHHELD_MSG)]


def test_note_shizuku_auth_blocks_path_traversal_and_symlink_escape(monkeypatch, tmp_path):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "LOG_ROOT", str(tmp_path))
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))

    bad_hosts = ["../escape", "foo/bar", "foo\\bar", "s24\x00evil", "..", ".", ""]
    for bad_host in bad_hosts:
        firerpa_heal.note_shizuku_auth(bad_host, True)

    state_dir = tmp_path / "state" / "firerpa-heal"
    assert not (tmp_path / "state" / "escape.shizuku-auth").exists()
    assert not state_dir.exists()
    assert len(logs) == len(bad_hosts)
    assert all(level == firerpa_heal.WARNING and "invalid host" in msg for level, msg in logs)

    outside = tmp_path / "outside.shizuku-auth"
    outside.write_text("ok")
    state_dir.mkdir(parents=True)
    link = state_dir / "linked.shizuku-auth"
    link.symlink_to(outside)

    firerpa_heal.note_shizuku_auth("linked", True)

    assert outside.read_text() == "ok"
    assert list(state_dir.iterdir()) == [link]
    assert logs[-1][0] == firerpa_heal.WARNING and "outside state dir" in logs[-1][1]


def test_note_shizuku_auth_rejects_symlinked_state_dir(monkeypatch, tmp_path):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "LOG_ROOT", str(tmp_path))
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (tmp_path / "state").mkdir()
    state_dir = tmp_path / "state" / "firerpa-heal"
    state_dir.symlink_to(outside_dir)

    firerpa_heal.note_shizuku_auth("s24", True)

    assert state_dir.is_symlink()
    assert list(outside_dir.iterdir()) == []
    assert len(logs) == 1
    assert logs[0][0] == firerpa_heal.WARNING and "symlinked state dir" in logs[0][1]


def test_note_shizuku_auth_does_not_follow_intradir_symlink_on_read(monkeypatch, tmp_path):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "LOG_ROOT", str(tmp_path))
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))

    state_dir = tmp_path / "state" / "firerpa-heal"
    state_dir.mkdir(parents=True)
    target = state_dir / "b.shizuku-auth"
    target.write_text("unanswered")
    link = state_dir / "a.shizuku-auth"
    link.symlink_to(target)

    # Because O_NOFOLLOW prevents reading target ("unanswered"), previous defaults
    # to "ok", triggering os.replace on link itself while leaving target untouched.
    firerpa_heal.note_shizuku_auth("a", True)

    assert not link.is_symlink()
    assert link.read_text() == "unanswered"
    assert target.read_text() == "unanswered"
    assert logs == [(firerpa_heal.WARNING, "a: " + firerpa_heal.SHIZUKU_START_WITHHELD_MSG)]


def test_note_shizuku_auth_rejects_control_chars_spaces_and_overlong_hosts(monkeypatch, tmp_path):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_heal, "LOG_ROOT", str(tmp_path))
    monkeypatch.setattr(firerpa_heal, "_log", lambda level, msg: logs.append((level, msg)))

    bad_hosts = ["s24\n", "s24\nevil", "s24\r", "s24 evil", "\x1b[31m", "s24\x1b[31m", "a" * 241]
    for bad_host in bad_hosts:
        firerpa_heal.note_shizuku_auth(bad_host, True)

    state_dir = tmp_path / "state" / "firerpa-heal"
    assert not state_dir.exists()
    assert len(logs) == len(bad_hosts)
    for level, msg in logs:
        assert level == firerpa_heal.WARNING
        assert "invalid host" in msg
        assert "\n" not in msg and "\r" not in msg and "\x1b" not in msg

    max_host = "a" * 240
    firerpa_heal.note_shizuku_auth(max_host, True)
    assert (state_dir / f"{max_host}.shizuku-auth").read_text() == "unanswered"
