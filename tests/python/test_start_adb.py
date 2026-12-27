"""Unit tests for the Python Termux boot supervisor."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "device" / "termux" / "py"))

import start_adb


def test_cfserverd_argv_quiet_by_default(monkeypatch):
    monkeypatch.delenv("STAYTURGID_CFSERVERD_VERBOSE", raising=False)
    argv = start_adb._cfserverd_argv()
    assert argv[-2:] == ["-Ff", start_adb.CF_SERVERD_CF]
    assert "-v" not in argv and "-d" not in argv


def test_cfserverd_argv_verbose_toggle(monkeypatch):
    for val, flag in [("1", "-v"), ("v", "-v"), ("2", "-d"), ("debug", "-d")]:
        monkeypatch.setenv("STAYTURGID_CFSERVERD_VERBOSE", val)
        assert start_adb._cfserverd_argv()[-1] == flag, val
    monkeypatch.setenv("STAYTURGID_CFSERVERD_VERBOSE", "0")
    assert start_adb._cfserverd_argv()[-1] == start_adb.CF_SERVERD_CF
    monkeypatch.setenv("STAYTURGID_CFSERVERD_VERBOSE", "--log-level=verbose")
    assert start_adb._cfserverd_argv()[-1] == "--log-level=verbose"


def test_shell_transport_prefers_localhost_adb(monkeypatch):
    monkeypatch.setattr(start_adb, "_adb_connect", lambda: "device")
    monkeypatch.setattr(start_adb, "_run", lambda *args, **kwargs: 0)
    monkeypatch.setattr(start_adb, "_capture", lambda *args, **kwargs: (0, "2000\n"))

    command, name = start_adb._shell_transport()

    assert command == ["adb", "-s", "localhost:5555", "shell"]
    assert name == "localhost-adb"


def test_shell_transport_falls_back_to_rish(monkeypatch):
    responses = iter([(-1, ""), (0, "Entering shell...\n2000\n"), (0, "2000\n")])
    monkeypatch.setattr(start_adb, "_adb_connect", lambda: "device")
    monkeypatch.setattr(start_adb, "_run", lambda *args, **kwargs: 0)
    monkeypatch.setattr(start_adb, "_capture", lambda *args, **kwargs: next(responses))
    monkeypatch.setattr(start_adb.os, "access", lambda *args, **kwargs: True)

    command, name = start_adb._shell_transport()

    assert command == ["adb", "-s", "localhost:5555", "shell"]
    assert name == "localhost-adb-rish-recovered"


def test_shell_transport_leaves_adbd_alone_while_unauthorised(monkeypatch):
    """A rish `ctl.restart adbd` drops the connection showing the dialog, and
    adb's re-dial raises another: never while Termux's key is unauthorised."""
    commands = []
    monkeypatch.setattr(start_adb, "_adb_connect", lambda: "waiting")
    monkeypatch.setattr(start_adb, "_run", lambda command, **_kwargs: commands.append(command) or 0)
    monkeypatch.setattr(start_adb, "_capture", lambda command, **_kwargs: commands.append(command) or (0, "2000\n"))
    monkeypatch.setattr(start_adb.os, "access", lambda *args, **kwargs: True)

    command, name = start_adb._shell_transport()

    assert command is None
    assert name == start_adb.ADB_UNAUTHORISED
    assert commands == []


def test_shell_transport_rish_recovery_stops_when_dialog_appears(monkeypatch):
    """Port was closed, rish reopened it, and adbd now wants the dialog
    answered: one connection offered the key, so stop polling."""
    states = iter(["down", "waiting"])
    connects = []

    def fake_connect():
        connects.append(True)
        return next(states)

    monkeypatch.setattr(start_adb, "_adb_connect", fake_connect)
    monkeypatch.setattr(start_adb, "_run", lambda *args, **kwargs: 0)
    monkeypatch.setattr(start_adb, "_capture", lambda *args, **kwargs: (0, "2000\n"))
    monkeypatch.setattr(start_adb.os, "access", lambda *args, **kwargs: True)
    monkeypatch.setattr(start_adb.time, "sleep", lambda *_: None)

    command, name = start_adb._shell_transport()

    assert (command, name) == (None, start_adb.ADB_UNAUTHORISED)
    assert len(connects) == 2


def test_launch_reports_unauthorised_adb(monkeypatch):
    monkeypatch.setattr(start_adb, "_shell_run", lambda *args, **kwargs: (-1, start_adb.ADB_UNAUTHORISED))
    ran = []
    monkeypatch.setattr(start_adb, "_run", lambda command, **_kwargs: ran.append(command) or 0)
    messages = []
    monkeypatch.setattr(start_adb, "_boot_log", messages.append)

    assert start_adb._launch_firerpa_via_shell("restart") is False
    assert ran == []
    assert messages == ["FIRERPA restart: adb unauthorised, waiting for the user"]


def test_adb_connect_uses_shared_gate(monkeypatch):
    import stayturgid_shell

    calls = []
    monkeypatch.setattr(stayturgid_shell, "adb_connect", lambda **kwargs: calls.append(kwargs) or "waiting")
    monkeypatch.setattr(start_adb, "_run", lambda *args, **kwargs: pytest.fail("bare adb connect bypassed the gate"))

    assert start_adb._adb_connect() == "waiting"
    assert calls == [{"timeout": 5}]


def test_adb_connect_without_the_gate_module_never_connects_bare(monkeypatch):
    monkeypatch.setattr(start_adb, "_sh", None)
    monkeypatch.setattr(start_adb, "_run", lambda *args, **kwargs: pytest.fail("bare adb connect bypassed the gate"))

    assert start_adb._adb_connect() == "down"


class _StopLoop(BaseException):
    pass


def _daemon_loop_boot_commands(monkeypatch, gate_state):
    ran = []
    monkeypatch.setenv("STAYTURGID_BOOT_SETTLE_SEC", "0")
    monkeypatch.setattr(start_adb.time, "sleep", lambda *_: None)
    monkeypatch.setattr(start_adb.signal, "signal", lambda *args: None)
    monkeypatch.setattr(start_adb, "_run", lambda command, **_kwargs: ran.append(command) or 0)
    monkeypatch.setattr(start_adb, "_adb_connect", lambda: gate_state)

    def stop():
        raise _StopLoop

    monkeypatch.setattr(start_adb, "_ensure_dirs", stop)

    with pytest.raises(_StopLoop):
        start_adb.daemon_loop()
    return ran


@pytest.mark.parametrize("gate_state", ["device", "down"])
def test_daemon_loop_keeps_adb_tcpip_on_one_serial(monkeypatch, gate_state):
    """`adb tcpip 5555` stays as on master (it is what opens 5555 when Termux's
    only transport is a Wireless-debugging one); 127.0.0.1:5555 stays gone."""
    ran = _daemon_loop_boot_commands(monkeypatch, gate_state)
    assert ran == [["adb", "tcpip", "5555"]]


def test_daemon_loop_skips_adb_tcpip_while_a_dialog_is_pending(monkeypatch):
    assert _daemon_loop_boot_commands(monkeypatch, "waiting") == []


class _FakePhone:
    """adbd behind Termux's adb server on a virtual clock: an authorised key,
    5555 closed (row "offline"), and a rish restart that leaves the row
    offline for one second before it comes back as "device"."""

    def __init__(self, row="offline"):
        self.row = row
        self.clock = 0.0
        self.restarted_at = None
        self.restarts = 0

    def state(self):
        if self.restarted_at is not None:
            return "offline" if self.clock < self.restarted_at + 1 else "device"
        return self.row

    def sleep(self, seconds):
        self.clock += seconds

    def restart_adbd(self):
        self.restarts += 1
        self.restarted_at = self.clock

    def adb(self, args, timeout=60, input_text=None):
        import subprocess

        sub = args[1] if len(args) > 1 else ""
        if sub == "devices":
            row = self.state()
            out = "List of devices attached\n" + ("localhost:5555\t%s\n" % row if row else "")
            return subprocess.CompletedProcess(args, 0, out, "")
        if sub == "connect":
            if self.state():
                return subprocess.CompletedProcess(args, 0, "already connected to localhost:5555\n", "")
            return subprocess.CompletedProcess(args, 1, "failed to connect: Connection refused\n", "")
        if sub == "disconnect":
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 1, "", "unexpected")


def test_shell_transport_offline_after_restart_still_recovers_via_rish(monkeypatch, tmp_path):
    """Review finding 5: through the real gate, a transport that is offline
    before and just after the rish restart must reach a uid-2000 shell with
    rish issued once, and leave no back-off marker."""
    import stayturgid_shell

    phone = _FakePhone()
    monkeypatch.setattr(stayturgid_shell, "STG", str(tmp_path / ".stayturgid"))
    monkeypatch.setattr(stayturgid_shell, "_boot_epoch", lambda: None, raising=False)
    monkeypatch.setattr(stayturgid_shell, "run", phone.adb)
    monkeypatch.setattr(start_adb.time, "sleep", phone.sleep)
    monkeypatch.setattr(start_adb.os, "access", lambda *args, **kwargs: True)

    def fake_capture(command, **_kwargs):
        if command[0] == start_adb.RISH:
            return 0, "2000\n"
        return (0, "2000\n") if phone.state() == "device" else (1, "error: device offline\n")

    def fake_run(command, **_kwargs):
        if command[0] == start_adb.RISH and "ctl.restart adbd" in command[-1]:
            phone.restart_adbd()
        return 0

    monkeypatch.setattr(start_adb, "_capture", fake_capture)
    monkeypatch.setattr(start_adb, "_run", fake_run)

    command, name = start_adb._shell_transport()

    assert (command, name) == (["adb", "-s", "localhost:5555", "shell"], "localhost-adb-rish-recovered")
    assert phone.restarts == 1
    assert not os.path.exists(stayturgid_shell.adb_auth_marker())


class _ReauthPhone:
    """Termux's adb server around a revoke, on a virtual clock. ``rows`` is a
    timeline of (from_time, localhost:5555 state); ``repair_pass`` stands in
    for stayturgid_repair.py and records when it ran."""

    def __init__(self, gate):
        self.gate = gate
        self.clock = 1_000_000.0
        self.rows = [(0.0, "device")]
        self.adb_calls = []
        self.passes = []
        self.pass_rc = 0
        self.log = []

    def state(self):
        return [row for start, row in self.rows if start <= self.clock][-1]

    def at(self, offset, row):
        self.rows.append((self.clock + offset, row))

    def sleep(self, seconds):
        assert seconds > 0
        self.clock += seconds

    def adb(self, args, timeout=60, input_text=None):
        self.adb_calls.append((self.clock, args[1]))
        if args[1] == "devices":
            out = "List of devices attached\nlocalhost:5555\t%s\n" % self.state()
            return subprocess.CompletedProcess(args, 0, out, "")
        return subprocess.CompletedProcess(args, 0, "", "")

    def revoke(self):
        """The operator revokes; the repair pass that runs next stands down."""
        self.rows.append((self.clock, "unauthorized"))
        assert self.gate.adb_connect(now=self.clock) == "waiting"

    def repair_pass(self):
        self.passes.append(self.clock)
        return self.pass_rc

    def connects(self):
        return [call for call in self.adb_calls if call[1] == "connect"]


@pytest.fixture
def reauth(monkeypatch, tmp_path):
    import stayturgid_shell

    stg = tmp_path / ".stayturgid"
    phone = _ReauthPhone(stayturgid_shell)
    monkeypatch.setattr(stayturgid_shell, "STG", str(stg))
    monkeypatch.setattr(stayturgid_shell, "_boot_epoch", lambda: None)
    monkeypatch.setattr(stayturgid_shell, "run", phone.adb)
    monkeypatch.setattr(start_adb, "_sh", stayturgid_shell)
    monkeypatch.setattr(start_adb, "ADB_REAUTH_STAMP", str(stg / "state" / "adb-reauth-repair"))
    monkeypatch.setattr(
        start_adb, "time", SimpleNamespace(monotonic=lambda: phone.clock, time=lambda: phone.clock, sleep=phone.sleep)
    )
    monkeypatch.setattr(start_adb, "_boot_log", phone.log.append)
    monkeypatch.setattr(start_adb, "_run_repair_pass", phone.repair_pass)
    # The wifi reassert is a separate adb shell; these tests cover re-auth only.
    monkeypatch.setattr(start_adb, "_reassert_wireless_debugging", lambda: None)
    return phone


def test_reauth_sleep_without_a_marker_does_nothing(reauth):
    start = reauth.clock

    start_adb._sleep_watching_adb_auth(900)

    assert reauth.clock == start + 900
    assert reauth.adb_calls == []
    assert reauth.passes == []
    assert not os.path.exists(start_adb.ADB_REAUTH_STAMP)


def test_reauth_sleep_runs_no_pass_while_the_key_is_still_unauthorised(reauth):
    reauth.revoke()
    marker = reauth.gate.adb_auth_marker()
    reauth.adb_calls.clear()
    start = reauth.clock

    start_adb._sleep_watching_adb_auth(900)

    assert reauth.clock == start + 900
    assert reauth.passes == []
    assert os.path.exists(marker)
    assert not os.path.exists(start_adb.ADB_REAUTH_STAMP)
    # Read-only polling at the short cadence: no connect, so no new dialog.
    assert reauth.connects() == []
    assert len(reauth.adb_calls) == 900 / start_adb.ADB_REAUTH_POLL_SEC


def test_reauth_sleep_runs_one_pass_once_the_key_is_accepted(reauth):
    reauth.revoke()
    with open(reauth.gate.adb_auth_marker()) as f:
        marker_text = f.read().strip()
    reauth.at(65, "device")
    start = reauth.clock

    start_adb._sleep_watching_adb_auth(900)

    assert reauth.passes == [start + 70]
    assert reauth.clock == start + 900
    assert not os.path.exists(reauth.gate.adb_auth_marker())
    with open(start_adb.ADB_REAUTH_STAMP) as f:
        assert f.read().split(None, 1) == [str(int(start + 70)), marker_text + "\n"]
    assert reauth.connects() == []
    # The marker is gone, so the rest of the sleep reads nothing from adb.
    assert [when for when, _ in reauth.adb_calls if when > start + 70] == []


def test_reauth_second_event_gets_one_more_pass(reauth):
    reauth.revoke()
    reauth.at(30, "device")
    start_adb._sleep_watching_adb_auth(900)
    assert len(reauth.passes) == 1

    reauth.revoke()
    reauth.at(125, "device")
    second = reauth.clock
    start_adb._sleep_watching_adb_auth(900)

    assert reauth.passes[1:] == [second + 130]
    assert len(reauth.passes) == 2
    assert not os.path.exists(reauth.gate.adb_auth_marker())


def test_reauth_failed_pass_is_left_to_the_timer(reauth, monkeypatch):
    """A marker that survives a failed pass must not retrigger it every 10 s."""
    reauth.revoke()
    reauth.at(10, "device")
    reauth.pass_rc = 1
    monkeypatch.setattr(reauth.gate, "_clear_adb_auth_marker", lambda: None)

    start_adb._sleep_watching_adb_auth(900)

    assert len(reauth.passes) == 1
    assert os.path.exists(reauth.gate.adb_auth_marker())
    assert any("rc=1" in line for line in reauth.log)


def test_reauth_sleep_reasserts_wifi_on_the_idle_cadence(reauth, monkeypatch):
    calls = []
    monkeypatch.setattr(start_adb, "_reassert_wireless_debugging", lambda: calls.append(reauth.clock))

    start_adb._sleep_watching_adb_auth(900)

    assert len(calls) == 900 / start_adb.ADB_REAUTH_IDLE_SEC
    assert reauth.adb_calls == []


def test_reauth_sleep_does_not_reassert_wifi_while_auth_is_pending(reauth, monkeypatch):
    calls = []
    monkeypatch.setattr(start_adb, "_reassert_wireless_debugging", lambda: calls.append(1))
    reauth.revoke()

    start_adb._sleep_watching_adb_auth(900)

    assert calls == []


def test_reassert_wireless_debugging_puts_only_when_off(monkeypatch):
    calls = []
    logs = []

    def capture(cmd, timeout=30):
        calls.append(cmd[-1])
        if cmd[-1].startswith("settings get"):
            return (0, "0\r\n") if calls.count("settings get global adb_wifi_enabled") == 1 else (0, "1\n")
        return 0, ""

    monkeypatch.setattr(start_adb, "_capture", capture)
    monkeypatch.setattr(start_adb, "_boot_log", logs.append)
    monkeypatch.setattr(start_adb, "_adb_auth_marker_text", lambda: None)

    start_adb._reassert_wireless_debugging()

    assert calls == [
        "settings get global adb_wifi_enabled",
        "settings put global adb_wifi_enabled 1",
        "settings get global adb_wifi_enabled",
    ]
    assert logs == ["wireless debugging was off after a wifi change -> re-enabled adb_wifi_enabled"]


def test_reassert_wireless_debugging_leaves_an_already_on_toggle(monkeypatch):
    calls = []
    monkeypatch.setattr(start_adb, "_capture", lambda cmd, timeout=30: calls.append(cmd[-1]) or (0, "1\n"))
    monkeypatch.setattr(start_adb, "_boot_log", lambda msg: calls.append("log"))
    monkeypatch.setattr(start_adb, "_adb_auth_marker_text", lambda: None)

    start_adb._reassert_wireless_debugging()

    assert calls == ["settings get global adb_wifi_enabled"]


def test_reassert_wireless_debugging_stands_down_while_auth_dialog_is_pending(monkeypatch):
    calls = []
    monkeypatch.setattr(start_adb, "_capture", lambda cmd, timeout=30: calls.append(cmd) or (0, "0\n"))
    monkeypatch.setattr(start_adb, "_adb_auth_marker_text", lambda: "unauthorized")

    start_adb._reassert_wireless_debugging()

    assert calls == []


def test_run_repair_pass_is_the_ordinary_entry(monkeypatch, tmp_path):
    monkeypatch.setattr(start_adb, "BIN", str(tmp_path))
    assert start_adb._run_repair_pass() is None

    script = tmp_path / "stayturgid_repair.py"
    script.write_text("")
    script.chmod(0o755)
    ran = []
    monkeypatch.setattr(
        start_adb.subprocess, "run", lambda cmd, **kwargs: ran.append(cmd) or subprocess.CompletedProcess(cmd, 3)
    )

    assert start_adb._run_repair_pass() == 3
    assert ran == [["python3", str(script)]]


def test_launch_accepts_listener_after_client_timeout(monkeypatch):
    monkeypatch.setattr(start_adb, "_shell_run", lambda *args, **kwargs: (0, "localhost-adb"))
    monkeypatch.setattr(start_adb, "_run", lambda *args, **kwargs: -1)
    monkeypatch.setattr(start_adb, "_firerpa_alive", lambda: True)
    monkeypatch.setattr(start_adb.time, "sleep", lambda *_: None)
    messages = []
    monkeypatch.setattr(start_adb, "_boot_log", messages.append)

    assert start_adb._launch_firerpa_via_shell("test") is True
    assert any("confirmed" in message for message in messages)


def test_launch_uses_accessibility_coexistence_lifecycle(monkeypatch):
    commands = []
    monkeypatch.setattr(start_adb, "_shell_run", lambda *args, **kwargs: (0, "localhost-adb"))
    monkeypatch.setattr(
        start_adb,
        "_run",
        lambda command, **_kwargs: commands.append(command) or 0,
    )
    messages = []
    monkeypatch.setattr(start_adb, "_boot_log", messages.append)

    assert start_adb._launch_firerpa_via_shell("test") is True
    assert commands[0][:2] == [sys.executable, start_adb.FIRERPA_LIFECYCLE]
    assert "--adb-target" in commands[0]
    assert "launch.sh" not in commands[0]
    assert any("accessibility coexistence" in message for message in messages)


def test_launch_passes_firerpa_lifecycle_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], object]] = []

    def fake_run(command: list[str], **kwargs: object) -> int:
        calls.append((command, kwargs.get("timeout")))
        return 0

    monkeypatch.setattr(start_adb, "_shell_run", lambda *args, **kwargs: (0, "localhost-adb"))
    monkeypatch.setattr(start_adb, "_run", fake_run)
    monkeypatch.setattr(start_adb, "_boot_log", lambda _msg: None)

    assert start_adb._launch_firerpa_via_shell("test") is True
    assert len(calls) == 1
    assert calls[0][0][:2] == [sys.executable, start_adb.FIRERPA_LIFECYCLE]
    assert calls[0][1] == start_adb.FIRERPA_LIFECYCLE_TIMEOUT_SEC


def _const_number(node: ast.AST) -> float | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    return None


def _is_self_attr(node: ast.AST, attr: str) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
        and node.attr == attr
    )


def _func_default_timeout(fn: ast.FunctionDef) -> float:
    positional = fn.args.args
    pos_defaults = [None] * (len(positional) - len(fn.args.defaults)) + list(fn.args.defaults)
    for arg, default in zip(positional, pos_defaults, strict=True):
        if arg.arg == "timeout" and default is not None:
            value = _const_number(default)
            assert value is not None, f"Non-constant timeout default in {fn.name}"
            return value
    for arg, default in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True):
        if arg.arg == "timeout" and default is not None:
            value = _const_number(default)
            assert value is not None, f"Non-constant timeout default in {fn.name}"
            return value
    raise AssertionError(f"Could not find timeout default in {fn.name}")


def _timeout_arg(call: ast.Call, default: float) -> float:
    for kw in call.keywords:
        if kw.arg == "timeout":
            value = _const_number(kw.value)
            assert value is not None, f"Non-constant timeout kwarg in call at line {call.lineno}"
            return value
    if len(call.args) >= 2:
        value = _const_number(call.args[1])
        assert value is not None, f"Non-constant timeout positional arg in call at line {call.lineno}"
        return value
    return default


def _iter_direct_nodes(root: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes in root's body without descending into nested defs/classes/lambdas."""
    stack: list[ast.AST] = list(ast.iter_child_nodes(root))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _check_active_driver_caching(methods: dict[str, ast.FunctionDef], run_default: float) -> float:
    init_fn = methods["__init__"]
    init_none = False
    for node in ast.walk(init_fn):
        if (
            isinstance(node, ast.AnnAssign)
            and _is_self_attr(node.target, "_active_driver")
            and isinstance(node.value, ast.Constant)
            and node.value.value is None
        ) or (
            isinstance(node, ast.Assign)
            and any(_is_self_attr(target, "_active_driver") for target in node.targets)
            and isinstance(node.value, ast.Constant)
            and node.value.value is None
        ):
            init_none = True
    assert init_none, "FirerpaLifecycle.__init__ must initialize self._active_driver = None"

    prop_fn = methods["active_driver"]
    assert any(isinstance(dec, ast.Name) and dec.id == "property" for dec in prop_fn.decorator_list), (
        "active_driver must remain a @property"
    )

    guard_blocks = [
        stmt
        for stmt in prop_fn.body
        if isinstance(stmt, ast.If)
        and isinstance(stmt.test, ast.Compare)
        and _is_self_attr(stmt.test.left, "_active_driver")
        and len(stmt.test.ops) == 1
        and isinstance(stmt.test.ops[0], ast.Is)
        and len(stmt.test.comparators) == 1
        and isinstance(stmt.test.comparators[0], ast.Constant)
        and stmt.test.comparators[0].value is None
    ]
    assert len(guard_blocks) == 1, "active_driver must guard discovery with 'if self._active_driver is None:'"
    guard = guard_blocks[0]

    assigned_in_guard = any(
        _is_self_attr(node, "_active_driver") and isinstance(node.ctx, ast.Store)
        for stmt in guard.body
        for node in ast.walk(stmt)
        if isinstance(node, ast.Attribute)
    )
    assert assigned_in_guard, "active_driver must cache its result on self._active_driver"

    for name, fn in methods.items():
        if name in ("__init__", "active_driver"):
            continue
        for node in ast.walk(fn):
            if (
                isinstance(node, ast.Attribute)
                and _is_self_attr(node, "_active_driver")
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ):
                raise AssertionError(f"{name}() mutates cached self._active_driver")

    outside_stmts = [stmt for stmt in prop_fn.body if stmt is not guard] + list(guard.orelse)
    outside_calls = [
        node
        for stmt in outside_stmts
        for node in _iter_direct_nodes(stmt)
        if isinstance(node, ast.Call)
        and (_is_self_attr(node.func, "_run") or (isinstance(node.func, ast.Attribute) and node.func.attr == "run"))
    ]
    assert not outside_calls, "active_driver must not run shell commands outside the cache guard"

    timeout = 0.0
    for stmt in guard.body:
        for node in _iter_direct_nodes(stmt):
            if isinstance(node, ast.Call) and _is_self_attr(node.func, "_run"):
                timeout += _timeout_arg(node, run_default)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run":
                raise AssertionError("Unexpected .run() call inside active_driver")
    assert timeout > 0.0, "Expected self._run() call inside active_driver cache guard"
    return timeout


def _parse_firerpa_lifecycle_budget(path: Path) -> dict[str, float]:
    """Derive the worst-case sequential command + wait budget for firerpa_lifecycle.py via AST."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    default_timeouts: list[float] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "--timeout"
        ):
            for kw in node.keywords:
                if kw.arg == "default":
                    value = _const_number(kw.value)
                    assert value is not None, "Non-constant --timeout default in firerpa_lifecycle.py"
                    default_timeouts.append(value)
    assert len(default_timeouts) == 1, f"Expected one --timeout default, found {default_timeouts}"
    wait_default = default_timeouts[0]

    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    assert "ShellTransport" in classes, "Could not find ShellTransport in firerpa_lifecycle.py"
    assert "FirerpaLifecycle" in classes, "Could not find FirerpaLifecycle in firerpa_lifecycle.py"

    transport_methods = {
        node.name: node for node in classes["ShellTransport"].body if isinstance(node, ast.FunctionDef)
    }
    methods = {node.name: node for node in classes["FirerpaLifecycle"].body if isinstance(node, ast.FunctionDef)}
    for required in (
        "__init__",
        "_run",
        "active_driver",
        "_remote_sha256",
        "_copy_atomic",
        "_port_open",
        "driver_pids",
        "validate",
        "_launch_signed_server",
        "_activate_coexistence_driver",
        "start",
    ):
        assert required in methods, f"Could not find FirerpaLifecycle.{required} in firerpa_lifecycle.py"

    transport_run_default = _func_default_timeout(transport_methods["run"])
    run_default = _func_default_timeout(methods["_run"])
    active_driver_timeout = _check_active_driver_caching(methods, run_default)

    def _sum_helper(name: str, *, callee: str, default: float) -> float:
        total = 0.0
        for node in _iter_direct_nodes(methods[name]):
            if isinstance(node, ast.Call):
                if callee == "_run" and _is_self_attr(node.func, "_run"):
                    total += _timeout_arg(node, default)
                elif callee == "transport.run" and isinstance(node.func, ast.Attribute) and node.func.attr == "run":
                    total += _timeout_arg(node, default)
        assert total > 0.0, f"Could not find {callee} timeout in FirerpaLifecycle.{name}"
        return total

    helper_timeouts: dict[str, float] = {
        "_remote_sha256": _sum_helper("_remote_sha256", callee="_run", default=run_default),
        "_copy_atomic": _sum_helper("_copy_atomic", callee="_run", default=run_default),
        "_port_open": _sum_helper("_port_open", callee="transport.run", default=transport_run_default),
        "driver_pids": _sum_helper("driver_pids", callee="transport.run", default=transport_run_default),
    }

    def _sum_phase(
        name: str,
        *,
        delegated: set[str] | None = None,
        count_active_driver: bool = False,
    ) -> float:
        fn = methods[name]
        skip = delegated or set()
        total = 0.0
        active_driver_counted = False

        # Ensure nested helper functions (e.g. _wait_for predicates) do not hide extra
        # wait phases or shell command wrappers outside the accounted _wait_for budget.
        for node in ast.walk(fn):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and node is not fn:
                nested_name = "<lambda>" if isinstance(node, ast.Lambda) else node.name
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Call):
                        if isinstance(inner.func, ast.Name) and inner.func.id == "_wait_for":
                            raise AssertionError(f"Unexpected nested _wait_for in {name}.{nested_name}")
                        if isinstance(inner.func, ast.Attribute) and (
                            inner.func.attr == "run"
                            or _is_self_attr(inner.func, "_run")
                            or _is_self_attr(inner.func, "_copy_atomic")
                            or _is_self_attr(inner.func, "_remote_sha256")
                        ):
                            raise AssertionError(f"Unexpected nested command call in {name}.{nested_name}")

        for node in _iter_direct_nodes(fn):
            if count_active_driver and not active_driver_counted and _is_self_attr(node, "active_driver"):
                total += active_driver_timeout
                active_driver_counted = True
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name) and node.func.id == "_wait_for":
                wait_expr: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
                for kw in node.keywords:
                    if kw.arg == "timeout":
                        wait_expr = kw.value
                assert wait_expr is not None, f"Missing timeout argument in _wait_for call in {name}"
                if _is_self_attr(wait_expr, "timeout"):
                    total += wait_default
                else:
                    wait_value = _const_number(wait_expr)
                    assert wait_value is not None, f"Non-constant _wait_for timeout in {name}"
                    total += wait_value
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "run":
                total += _timeout_arg(node, transport_run_default)
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "self"
            ):
                attr = node.func.attr
                if attr in skip:
                    continue
                if attr == "_run":
                    total += _timeout_arg(node, run_default)
                elif attr in helper_timeouts:
                    total += helper_timeouts[attr]
                else:
                    raise AssertionError(f"Unexpected self.{attr}() call in {name}")

        if count_active_driver:
            assert active_driver_counted, f"Expected self.active_driver access in {name}"
        return total

    start_stmts = [
        stmt
        for stmt in methods["start"].body
        if not (
            isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)
        )
    ]
    assert start_stmts, "start() body is empty"
    start_first_stmt = start_stmts[0]
    assert (
        isinstance(start_first_stmt, ast.Expr)
        and isinstance(start_first_stmt.value, ast.Call)
        and _is_self_attr(start_first_stmt.value.func, "validate")
    ), "start() must call self.validate() first so active_driver is cached before pre-checks"

    delegated_phases = {"validate", "_launch_signed_server", "_activate_coexistence_driver"}
    return {
        "validate": _sum_phase("validate", count_active_driver=True),
        "start_prechecks": _sum_phase("start", delegated=delegated_phases),
        "_launch_signed_server": _sum_phase("_launch_signed_server"),
        "_activate_coexistence_driver": _sum_phase("_activate_coexistence_driver"),
    }


def test_firerpa_lifecycle_timeout_exceeds_default_budget() -> None:
    lifecycle_path = (
        REPO / "ansible_collections" / "stayturgid" / "firerpa" / "roles" / "firerpa" / "files" / "firerpa_lifecycle.py"
    )
    budget = _parse_firerpa_lifecycle_budget(lifecycle_path)
    assert budget == {
        "validate": 60.0,
        "start_prechecks": 35.0,
        "_launch_signed_server": 57.0,
        "_activate_coexistence_driver": 150.0,
    }
    declared_budget = sum(budget.values())
    assert declared_budget == 302.0
    assert start_adb.FIRERPA_LIFECYCLE_TIMEOUT_SEC >= declared_budget


def test_rotate_logs_caps_oversized_files(monkeypatch, tmp_path):
    """Oversized logs rotate to .1; small ones and the newest .1 are preserved."""
    stg_logs = tmp_path / "home" / ".stayturgid" / "logs"
    sd_logs = tmp_path / "sd" / "logs"
    stg_logs.mkdir(parents=True)
    sd_logs.mkdir(parents=True)
    monkeypatch.setattr(start_adb, "STG", str(stg_logs.parent))
    monkeypatch.setattr(start_adb, "SD", str(sd_logs.parent))
    monkeypatch.setenv("STAYTURGID_LOG_MAX_BYTES", "100")

    big = stg_logs / "repair-cfengine.log"
    small = stg_logs / "boot.log"
    mirrored = sd_logs / "watchdog.jsonl"
    big.write_text("x" * 500)
    small.write_text("y" * 10)
    mirrored.write_text("z" * 500)

    start_adb._rotate_logs()

    assert not big.exists()
    assert (stg_logs / "repair-cfengine.log.1").read_text() == "x" * 500
    assert small.read_text() == "y" * 10
    assert (sd_logs / "watchdog.jsonl.1").read_text() == "z" * 500

    # One generation only: a second rotation replaces .1 rather than making .1.1.
    big.write_text("n" * 500)
    start_adb._rotate_logs()
    assert (stg_logs / "repair-cfengine.log.1").read_text() == "n" * 500
    assert not (stg_logs / "repair-cfengine.log.1.1").exists()


def test_rotate_logs_disabled_by_zero_cap(monkeypatch, tmp_path):
    stg_logs = tmp_path / "home" / ".stayturgid" / "logs"
    stg_logs.mkdir(parents=True)
    monkeypatch.setattr(start_adb, "STG", str(stg_logs.parent))
    monkeypatch.setattr(start_adb, "SD", str(tmp_path / "missing"))
    monkeypatch.setenv("STAYTURGID_LOG_MAX_BYTES", "0")

    big = stg_logs / "repair.log"
    big.write_text("x" * 500)
    start_adb._rotate_logs()

    assert big.read_text() == "x" * 500


def test_try_sv_up_sshd_requires_sv_and_service_dir(monkeypatch, tmp_path):
    """No sv binary or no sshd service dir → False, caller starts sshd bare."""
    monkeypatch.setattr(start_adb, "PREFIX", str(tmp_path))
    assert start_adb.try_sv_up_sshd() is False


def test_try_sv_up_sshd_starts_runsvdir_then_sv_up(monkeypatch, tmp_path):
    prefix = tmp_path
    (prefix / "bin").mkdir()
    sv = prefix / "bin" / "sv"
    sv.write_text("#!/bin/sh\n")
    sv.chmod(0o755)
    (prefix / "var" / "service" / "sshd").mkdir(parents=True)
    monkeypatch.setattr(start_adb, "PREFIX", str(prefix))

    calls = []

    class _Result:
        def __init__(self, rc):
            self.returncode = rc

    def fake_run(cmd, **kwargs):
        calls.append(("run", cmd, kwargs.get("env")))
        if cmd[:2] == ["pgrep", "-f"] and "unsvdir" in cmd[2]:
            return _Result(1)  # runsvdir not running yet
        return _Result(0)

    bg = []
    monkeypatch.setattr(start_adb.subprocess, "run", fake_run)
    monkeypatch.setattr(start_adb, "_run_bg", lambda cmd, log_path=None: bg.append(cmd) or 0)
    monkeypatch.setattr(start_adb.time, "sleep", lambda s: None)

    assert start_adb.try_sv_up_sshd() is True
    assert bg == [["runsvdir", str(prefix / "var" / "service")]]
    sv_calls = [c for c in calls if c[1][0] == str(sv)]
    assert sv_calls and sv_calls[0][1][1:] == ["up", "sshd"]
    assert sv_calls[0][2]["SVDIR"] == str(prefix / "var" / "service")


def test_startup_sshd_prefers_sv_over_bare_start(monkeypatch, tmp_path):
    monkeypatch.setattr(start_adb, "PREFIX", str(tmp_path))

    class _Result:
        def __init__(self, rc):
            self.returncode = rc

    monkeypatch.setattr(start_adb.subprocess, "run", lambda cmd, **kw: _Result(1))
    sv_used = []
    monkeypatch.setattr(start_adb, "try_sv_up_sshd", lambda: sv_used.append(True) or True)
    bare = []
    monkeypatch.setattr(start_adb, "_run_bg", lambda cmd, log_path=None: bare.append(cmd) or 0)
    monkeypatch.setattr(start_adb, "_boot_log", lambda msg: None)

    start_adb.startup_sshd()

    assert sv_used == [True]
    assert bare == []
