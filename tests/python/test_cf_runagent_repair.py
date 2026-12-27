"""Regression tests for the Tier 3a CFEngine cf-runagent fallback.

Guards the two bugs that made the original fallback a no-op against a real
cf-runagent (CFEngine Core 3.28.0):

  1. `--protocol-version` is not a cf-runagent flag (it exits rc=1). The wire
     protocol is pinned in the config body instead, so it must never appear on
     the command line.
  2. A bare trailing host arg is parsed as an input FILE (overriding -f), not a
     host — the target must be passed via -H/--hail.

Also checks the cooldown stamp is written on the missing-config early-return so
an unprovisioned Mac does not re-probe port 5308 every health cycle.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import types
from pathlib import Path

import fleet_health_monitor as monitor

REPO_ROOT = Path(__file__).resolve().parents[2]
CF_RUNAGENT_J2 = REPO_ROOT / "ansible" / "roles" / "control_node" / "templates" / "cf-runagent.cf.j2"


def test_cf_runagent_cmd_targets_host_with_hail() -> None:
    cmd = monitor._cf_runagent_cmd("/opt/homebrew/bin/cf-runagent", "/cfg/cf-runagent.cf", "100.64.0.9")

    # No invalid protocol flag (protocol_version is pinned in the config body).
    assert "--protocol-version" not in cmd
    # Host is hailed via -H, immediately followed by the IP.
    assert "-H" in cmd
    assert cmd[cmd.index("-H") + 1] == "100.64.0.9"
    # The IP must not appear as a bare trailing positional (that would be parsed
    # as an input FILE and override -f).
    assert cmd[-1] != "100.64.0.9"
    assert cmd[-2:] == ["--remote-bundles", "stayturgid_heal"]
    # Config is passed with -f.
    assert cmd[cmd.index("-f") + 1] == "/cfg/cf-runagent.cf"


def _stub_reachable(monkeypatch) -> None:
    """Make the port-5308 TCP probe always succeed."""

    class _Sock:
        def close(self) -> None:  # noqa: D401
            pass

    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: _Sock())


def _setup_repair_env(
    monkeypatch, tmp_path: Path, *, create_config: bool = True, binary_path: str | None = "/usr/bin/cf-runagent"
):
    """Prepare isolated ROOT, reachable port 5308, and captured logs/events."""
    (tmp_path / "state").mkdir()
    if create_config:
        cfg_dir = tmp_path / "cfengine"
        cfg_dir.mkdir()
        (cfg_dir / "cf-runagent.cf").write_text("# stub config\n", encoding="utf-8")
    monkeypatch.setattr(monitor, "ROOT", str(tmp_path))
    monkeypatch.setattr(monitor.os, "access", lambda *_a, **_k: False)
    monkeypatch.setattr(monitor.shutil, "which", lambda name: binary_path if name == "cf-runagent" else None)
    _stub_reachable(monkeypatch)

    logs: list[tuple[int, str]] = []
    events: list[tuple[str, str, dict[str, object]]] = []
    monkeypatch.setattr(monitor, "_fleet_log", lambda level, msg: logs.append((level, msg)))
    monkeypatch.setattr(
        monitor,
        "_stats_event",
        lambda event_type, device, **details: events.append((event_type, device, details)),
    )
    return logs, events


def test_cf_log_snippet_sanitizes_and_truncates() -> None:
    assert monitor._cf_log_snippet(None) == ""
    assert monitor._cf_log_snippet("short ok line") == "short ok line"
    assert monitor._cf_log_snippet(b"utf8 \xff\xfe bytes\n") == "utf8 \ufffd\ufffd bytes"
    noisy = "\x1b[31mERR\x1b[0m\tline1\x00\x07\r\nline2\x7f\x85tail"
    assert monitor._cf_log_snippet(noisy) == "ERR line1 line2 tail"
    truncated = monitor._cf_log_snippet("x" * 20, limit=10)
    assert truncated == "xxxxxxx..."
    assert len(truncated) == 10
    assert monitor._cf_log_snippet("abcdef", limit=3) == "abc"
    assert monitor._cf_log_snippet("abcdef", limit=0) == ""


def test_missing_config_still_writes_cooldown_stamp(monkeypatch, tmp_path) -> None:
    """A Mac without a rendered cf-runagent.cf must not re-probe every cycle."""
    logs, events = _setup_repair_env(monkeypatch, tmp_path, create_config=False)

    def _boom(*_a, **_k):  # subprocess must NOT run when config is missing
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr(monitor.subprocess, "run", _boom)

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    stamp = tmp_path / "state" / "cfengine-heal-fallback-hd8"
    assert stamp.exists(), "cooldown stamp must be written even on missing-config early return"
    assert any(level == monitor.WARNING and "missing config" in msg for level, msg in logs)
    assert events == [], "heal_triggered must not be emitted when cf-runagent never ran"


def test_missing_binary_writes_cooldown_stamp_without_event(monkeypatch, tmp_path) -> None:
    logs, events = _setup_repair_env(monkeypatch, tmp_path, binary_path=None)

    def _boom(*_a, **_k):  # subprocess must NOT run when binary is missing
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr(monitor.subprocess, "run", _boom)

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    stamp = tmp_path / "state" / "cfengine-heal-fallback-hd8"
    assert stamp.exists(), "cooldown stamp must be written even on missing-binary early return"
    assert any(level == monitor.WARNING and "binary not found" in msg for level, msg in logs)
    assert events == [], "heal_triggered must not be emitted when cf-runagent is missing"


def test_success_path_uses_timeout_emits_event_and_logs_info_snippet(monkeypatch, tmp_path) -> None:
    logs, events = _setup_repair_env(monkeypatch, tmp_path)
    recorded_kwargs: list[dict[str, object]] = []

    def _fake_run(_cmd, **kwargs):
        recorded_kwargs.append(kwargs)
        return types.SimpleNamespace(returncode=0, stdout="R: healed\n  ok line\n", stderr="")

    monkeypatch.setattr(monitor.subprocess, "run", _fake_run)

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    assert len(recorded_kwargs) == 1
    assert recorded_kwargs[0]["timeout"] == monitor.CFENGINE_RUNAGENT_TIMEOUT_SEC
    assert events == [("heal_triggered", "hd8", {"heal": "cfengine"})]
    success_logs = [entry for entry in logs if "cf-runagent hd8 success:" in entry[1]]
    assert len(success_logs) == 1
    level, msg = success_logs[0]
    assert level == monitor.INFO
    assert "\n" not in msg
    assert "R: healed ok line" in msg


def test_failure_path_logs_warning_with_stderr_collapsed_and_truncated(monkeypatch, tmp_path) -> None:
    logs, events = _setup_repair_env(monkeypatch, tmp_path)
    long_stderr = "ERR line1\n" + ("a" * 150) + "\n" + ("b" * 200)

    monkeypatch.setattr(
        monitor.subprocess,
        "run",
        lambda *_a, **_k: types.SimpleNamespace(returncode=1, stdout="ignored stdout", stderr=long_stderr),
    )

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    assert events == [("heal_triggered", "hd8", {"heal": "cfengine"})]
    fail_logs = [entry for entry in logs if "cf-runagent hd8 failed (rc=1):" in entry[1]]
    assert len(fail_logs) == 1
    level, msg = fail_logs[0]
    assert level == monitor.WARNING
    assert "\n" not in msg
    snippet = msg.split("cf-runagent hd8 failed (rc=1): ", 1)[1]
    assert len(snippet) == monitor.CFENGINE_LOG_SNIPPET_CHARS
    assert snippet.startswith("ERR line1 " + ("a" * 150) + " b")
    assert snippet.endswith("...")


def test_failure_path_combines_non_empty_stderr_and_stdout(monkeypatch, tmp_path) -> None:
    logs, events = _setup_repair_env(monkeypatch, tmp_path)

    monkeypatch.setattr(
        monitor.subprocess,
        "run",
        lambda *_a, **_k: types.SimpleNamespace(
            returncode=1,
            stdout="Unspecified server refusal\n",
            stderr="warning: minor notice\n",
        ),
    )

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    assert events == [("heal_triggered", "hd8", {"heal": "cfengine"})]
    fail_logs = [entry for entry in logs if "cf-runagent hd8 failed (rc=1):" in entry[1]]
    assert len(fail_logs) == 1
    level, msg = fail_logs[0]
    assert level == monitor.WARNING
    assert msg.endswith("warning: minor notice | Unspecified server refusal")


def test_failure_path_falls_back_to_stdout_when_stderr_empty(monkeypatch, tmp_path) -> None:
    logs, events = _setup_repair_env(monkeypatch, tmp_path)
    stdout_refusal = "Unspecified server refusal\n" + ("x" * 140) + "\ntail"

    monkeypatch.setattr(
        monitor.subprocess,
        "run",
        lambda *_a, **_k: types.SimpleNamespace(returncode=1, stdout=stdout_refusal, stderr="   \n"),
    )

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    assert events == [("heal_triggered", "hd8", {"heal": "cfengine"})]
    fail_logs = [entry for entry in logs if "cf-runagent hd8 failed (rc=1):" in entry[1]]
    assert len(fail_logs) == 1
    level, msg = fail_logs[0]
    assert level == monitor.WARNING
    assert "\n" not in msg
    expected = "Unspecified server refusal " + ("x" * 140) + " tail"
    assert msg.endswith(expected)


def test_timeout_expired_logs_warning_and_emits_event(monkeypatch, tmp_path) -> None:
    logs, events = _setup_repair_env(monkeypatch, tmp_path)

    def _timeout(cmd, **_k):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=monitor.CFENGINE_RUNAGENT_TIMEOUT_SEC)

    monkeypatch.setattr(monitor.subprocess, "run", _timeout)

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    assert events == [("heal_triggered", "hd8", {"heal": "cfengine"})]
    timeout_logs = [entry for entry in logs if "timed out" in entry[1]]
    assert len(timeout_logs) == 1
    level, msg = timeout_logs[0]
    assert level == monitor.WARNING
    assert msg.endswith(f"timed out after {monitor.CFENGINE_RUNAGENT_TIMEOUT_SEC}s")


def test_timeout_expired_includes_output_snippet(monkeypatch, tmp_path) -> None:
    logs, events = _setup_repair_env(monkeypatch, tmp_path)

    def _timeout(cmd, **_k):
        raise subprocess.TimeoutExpired(
            cmd=cmd,
            timeout=monitor.CFENGINE_RUNAGENT_TIMEOUT_SEC,
            stderr=b"\x1b[31mhandshake stalled\x1b[0m\n",
        )

    monkeypatch.setattr(monitor.subprocess, "run", _timeout)

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    assert events == [("heal_triggered", "hd8", {"heal": "cfengine"})]
    timeout_logs = [entry for entry in logs if "timed out" in entry[1]]
    assert len(timeout_logs) == 1
    level, msg = timeout_logs[0]
    assert level == monitor.WARNING
    assert msg.endswith(f"timed out after {monitor.CFENGINE_RUNAGENT_TIMEOUT_SEC}s: handshake stalled")


def test_file_not_found_logs_warning_without_event(monkeypatch, tmp_path) -> None:
    logs, events = _setup_repair_env(monkeypatch, tmp_path)

    def _missing(*_a, **_k):
        raise FileNotFoundError("No such file or directory: 'cf-runagent'")

    monkeypatch.setattr(monitor.subprocess, "run", _missing)

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")

    assert events == [], "heal_triggered must not be emitted when cf-runagent failed to start"
    err_logs = [entry for entry in logs if "cf-runagent hd8 error:" in entry[1]]
    assert len(err_logs) == 1
    level, msg = err_logs[0]
    assert level == monitor.WARNING
    assert "cf-runagent" in msg


def test_runagent_timeout_exceeds_j2_protocol_timeout() -> None:
    text = CF_RUNAGENT_J2.read_text(encoding="utf-8")
    block = re.search(r"body\s+runagent\s+control\s*\{(.*?)\n\}", text, flags=re.DOTALL)
    assert block, f"{CF_RUNAGENT_J2}: body runagent control block not found"
    match = re.search(r'timeout\s*=>\s*"(\d+)"', block.group(1))
    assert match, f"{CF_RUNAGENT_J2}: timeout setting not found in body runagent control"
    j2_timeout = int(match.group(1))
    assert monitor.CFENGINE_RUNAGENT_TIMEOUT_SEC > j2_timeout


def test_cooldown_suppresses_second_attempt(monkeypatch, tmp_path) -> None:
    root = tmp_path
    (root / "state").mkdir()
    monkeypatch.setattr(monitor, "ROOT", str(root))
    _stub_reachable(monkeypatch)

    # Pre-write a fresh stamp -> within cooldown window.
    stamp = root / "state" / "cfengine-heal-fallback-hd8"
    stamp.write_text("0")
    os.utime(stamp, None)

    calls = []
    monkeypatch.setattr(monitor.subprocess, "run", lambda *a, **k: calls.append(a))

    monitor._try_cf_runagent_repair("hd8", "100.64.0.9")
    assert calls == [], "attempt within cooldown window must be suppressed"


def test_no_ts_ip_is_noop(monkeypatch) -> None:
    def _boom(*_a, **_k):
        raise AssertionError("should not probe without a ts_ip")

    monkeypatch.setattr(socket, "create_connection", _boom)
    monitor._try_cf_runagent_repair("hd8", "")
