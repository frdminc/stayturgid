"""Tests for control/bin/termux_pkg_nightly.py (site config, telemetry, and hardening)."""

from __future__ import annotations

import errno
import json
import os
import subprocess as sp
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import secretspec_exec
import termux_pkg_nightly as nightly
from ansible_context import AnsibleContext


def _join(*parts: str) -> str:
    return "".join(parts)


class _PipeStream:
    """Wrapper around a read fd matching the minimal Popen stream interface."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._closed = False

    def fileno(self) -> int:
        return self._fd

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            os.close(self._fd)


def _make_pipe_stream(data: bytes) -> _PipeStream:
    r_fd, w_fd = os.pipe()
    if data:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(w_fd, view[written:])
    os.close(w_fd)
    return _PipeStream(r_fd)


class _FakePopen:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "", pid: int = 4242) -> None:
        self.returncode = returncode
        self.pid = pid
        self.stdout = _make_pipe_stream(stdout.encode("utf-8"))
        self.stderr = _make_pipe_stream(stderr.encode("utf-8"))

    def poll(self) -> int:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode


def _patch_popen(monkeypatch: pytest.MonkeyPatch, handler) -> None:
    def fake_popen(command, **kwargs):
        return handler(command, **kwargs)

    monkeypatch.setattr(nightly.subprocess, "Popen", fake_popen)


def test_nightly_runner_uses_resolved_site_config(monkeypatch, tmp_path):
    context = AnsibleContext(
        config=tmp_path / "site" / "ansible.cfg",
        inventory=tmp_path / "site" / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="site overlay",
    )
    seen = {}

    monkeypatch.setattr(nightly, "resolve_ansible_context", lambda repo: context)
    monkeypatch.setattr(
        nightly,
        "resolved_env",
        lambda repo: {"ANSIBLE_CONFIG": str(context.config), "STAYTURGID_ROOT": str(repo), "PATH": "/usr/bin:/bin"},
    )
    monkeypatch.setattr(nightly, "require_inventory", lambda selected: None)
    monkeypatch.setattr(nightly, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(nightly, "LOG", tmp_path / "logs" / "nightly.log")
    monkeypatch.setattr(nightly, "trim_log", lambda: None)

    def fake_popen(command, **kwargs):
        seen["command"] = command
        seen["env"] = kwargs["env"]
        seen["shell"] = kwargs["shell"]
        return _FakePopen()

    _patch_popen(monkeypatch, fake_popen)

    # --check skips the #152 pre-check so Popen is only ansible-playbook.
    assert nightly.main(["--check", "--limit", "oneui-device"]) == 0
    assert seen["shell"] is False
    assert seen["command"] == [
        secretspec_exec.BOUNDARY_BIN,
        "run",
        "--reason",
        secretspec_exec.RUN_REASON,
        "--",
        "ansible-playbook",
        str(nightly.PLAYBOOK),
        "-e",
        f"stayturgid_repo_root={nightly.REPO_ROOT}",
        "--limit",
        "oneui-device",
        "--check",
        "--diff",
    ]
    assert seen["env"]["ANSIBLE_CONFIG"] == str(context.config)
    assert seen["env"]["STAYTURGID_ROOT"] == str(nightly.REPO_ROOT)


def test_nightly_blocked_by_concurrent_deploy(monkeypatch, tmp_path):
    """A deploy_fleet.py run already holding the fleet lock must block the
    nightly job rather than racing it (stayturgid issue #58)."""
    context = AnsibleContext(
        config=tmp_path / "site" / "ansible.cfg",
        inventory=tmp_path / "site" / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="site overlay",
    )
    logged = []

    monkeypatch.setattr(nightly, "resolve_ansible_context", lambda repo: context)
    monkeypatch.setattr(
        nightly,
        "resolved_env",
        lambda repo: {"ANSIBLE_CONFIG": str(context.config), "STAYTURGID_ROOT": str(repo), "PATH": "/usr/bin:/bin"},
    )
    monkeypatch.setattr(nightly, "require_inventory", lambda selected: None)
    monkeypatch.setattr(nightly, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(nightly, "LOG", tmp_path / "logs" / "nightly.log")
    monkeypatch.setattr(nightly, "trim_log", lambda: None)
    monkeypatch.setattr(nightly, "log", lambda msg: logged.append(msg))
    # Pre-check (#152) must not block or race the fleet lock; stub the script
    # path so the pre-step is skipped and only the locked ansible path runs.
    monkeypatch.setattr(nightly, "CHECK_UPDATES", Path("/nonexistent/check_termux_pkg_updates.py"))

    def fake_popen(command, **kwargs):
        raise AssertionError("ansible-playbook must not run while the fleet lock is held")

    _patch_popen(monkeypatch, fake_popen)

    with nightly.fleet_lock("deploy_fleet.py s24"):
        rc = nightly.main(["--limit", "oneui-device"])

    assert rc == 3
    assert any("already running" in msg for msg in logged)


def test_nightly_runs_precheck_before_upgrade(monkeypatch, tmp_path):
    """Issue #152: pre-upgrade check_termux_pkg_updates.py runs (and may
    hermes-notify) before ansible-playbook when not in --check mode."""
    context = AnsibleContext(
        config=tmp_path / "site" / "ansible.cfg",
        inventory=tmp_path / "site" / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="site overlay",
    )
    calls = []
    fake_check = tmp_path / "check_termux_pkg_updates.py"
    fake_check.write_text("# stub\n", encoding="utf-8")

    monkeypatch.setattr(nightly, "resolve_ansible_context", lambda repo: context)
    monkeypatch.setattr(
        nightly,
        "resolved_env",
        lambda repo: {"ANSIBLE_CONFIG": str(context.config), "STAYTURGID_ROOT": str(repo), "PATH": "/usr/bin:/bin"},
    )
    monkeypatch.setattr(nightly, "require_inventory", lambda selected: None)
    monkeypatch.setattr(nightly, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(nightly, "LOG", tmp_path / "logs" / "nightly.log")
    monkeypatch.setattr(nightly, "trim_log", lambda: None)
    monkeypatch.setattr(nightly, "CHECK_UPDATES", fake_check)

    def fake_popen(command, **kwargs):
        calls.append(list(command))
        return _FakePopen(0, stdout="No Termux package updates available on s24")

    _patch_popen(monkeypatch, fake_popen)

    assert nightly.main(["--limit", "s24"]) == 0
    assert len(calls) >= 2
    assert any("check_termux_pkg_updates.py" in str(c) for c in calls)
    assert any(c and "ansible-playbook" in c for c in calls)
    pre_idx = next(i for i, c in enumerate(calls) if "check_termux_pkg_updates.py" in str(c))
    ap_idx = next(i for i, c in enumerate(calls) if c and "ansible-playbook" in c)
    assert pre_idx < ap_idx
    assert "--limit" in calls[pre_idx]
    assert "s24" in calls[pre_idx]


def test_nightly_continues_when_precheck_times_out(monkeypatch, tmp_path):
    """Pre-check TimeoutExpired must not block the upgrade playbook (#152)."""
    context = AnsibleContext(
        config=tmp_path / "site" / "ansible.cfg",
        inventory=tmp_path / "site" / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="site overlay",
    )
    calls = []
    fake_check = tmp_path / "check_termux_pkg_updates.py"
    fake_check.write_text("# stub\n", encoding="utf-8")
    logged = []

    monkeypatch.setattr(nightly, "resolve_ansible_context", lambda repo: context)
    monkeypatch.setattr(
        nightly,
        "resolved_env",
        lambda repo: {"ANSIBLE_CONFIG": str(context.config), "STAYTURGID_ROOT": str(repo), "PATH": "/usr/bin:/bin"},
    )
    monkeypatch.setattr(nightly, "require_inventory", lambda selected: None)
    monkeypatch.setattr(nightly, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(nightly, "LOG", tmp_path / "logs" / "nightly.log")
    monkeypatch.setattr(nightly, "trim_log", lambda: None)
    monkeypatch.setattr(nightly, "CHECK_UPDATES", fake_check)
    monkeypatch.setattr(nightly, "log", lambda msg: logged.append(msg))

    def fake_popen(command, **kwargs):
        calls.append(list(command))
        if any("check_termux_pkg_updates.py" in str(part) for part in command):
            raise nightly.subprocess.TimeoutExpired(cmd=command, timeout=600)
        return _FakePopen(0)

    _patch_popen(monkeypatch, fake_popen)

    assert nightly.main(["--limit", "s24"]) == 0
    assert any(c and "ansible-playbook" in c for c in calls)
    assert any("pre-check failed" in msg for msg in logged)


def test_upgrade_playbook_continues_past_unreachable_hosts() -> None:
    """serial=1 + default max_fail_percentage=0 aborted remaining hosts when
    p7a timed out (2026-09-26 recap never reached t2e/hd8)."""
    import yaml

    plays = yaml.safe_load(nightly.PLAYBOOK.read_text(encoding="utf-8"))
    play = plays[0]
    assert play.get("ignore_unreachable") is True
    assert play.get("max_fail_percentage") == 100


# ── #310: per-host telemetry and a deduplicated Hermes notice ─────────────

_UNREACHABLE_AND_FAILED = """\
TASK [Update package indexes and full-upgrade Termux packages] ****************
fatal: [hd8]: UNREACHABLE! => {"changed": false, "msg": "Failed to connect to the host via ssh: ssh: connect to host 100.0.0.13 port 8022: Operation timed out", "unreachable": true}
...ignoring
fatal: [s24]: FAILED! => {"changed": false, "msg": "apt-get full-upgrade failed: E: Could not get lock"}
ok: [p7a]

PLAY RECAP *********************************************************************
hd8                        : ok=4    changed=0    unreachable=0    failed=0    skipped=0    rescued=0    ignored=4
p7a                        : ok=5    changed=1    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
s24                        : ok=2    changed=0    unreachable=0    failed=1    skipped=0    rescued=0    ignored=0
"""


def test_parse_host_failures_finds_ignored_unreachable_and_failed_hosts():
    failures = nightly.parse_host_failures(_UNREACHABLE_AND_FAILED)
    assert set(failures) == {"hd8", "s24"}
    assert failures["hd8"]["status"] == "unreachable"
    assert "Operation timed out" in failures["hd8"]["error"]
    assert failures["s24"] == {"status": "failed", "error": "apt-get full-upgrade failed: E: Could not get lock"}


def test_parse_host_failures_falls_back_to_the_recap():
    out = "PLAY RECAP ***\nt2e : ok=1 changed=0 unreachable=1 failed=0 skipped=0\nx : ok=1 changed=0 unreachable=0 failed=2\n"
    failures = nightly.parse_host_failures(out)
    assert failures["t2e"]["status"] == "unreachable"
    assert failures["x"]["status"] == "failed"


def test_parse_host_failures_is_empty_for_a_clean_run():
    assert nightly.parse_host_failures("PLAY RECAP ***\np7a : ok=5 changed=1 unreachable=0 failed=0\n") == {}


def _run_nightly(monkeypatch, tmp_path, stdout, rc, argv=None, send_ok=True):
    context = AnsibleContext(
        config=tmp_path / "site" / "ansible.cfg",
        inventory=tmp_path / "site" / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="site overlay",
    )
    records, notices = [], []
    monkeypatch.setattr(nightly, "resolve_ansible_context", lambda repo: context)
    monkeypatch.setattr(nightly, "resolved_env", lambda repo: {"PATH": "/usr/bin:/bin"})
    monkeypatch.setattr(nightly, "require_inventory", lambda selected: None)
    monkeypatch.setattr(nightly, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(nightly, "LOG", tmp_path / "logs" / "nightly.log")
    monkeypatch.setattr(nightly, "STATE_PATH", tmp_path / "state" / "termux-pkg-nightly.json")
    monkeypatch.setattr(nightly, "trim_log", lambda: None)
    monkeypatch.setattr(nightly, "CHECK_UPDATES", Path("/nonexistent/check_termux_pkg_updates.py"))
    monkeypatch.setattr(nightly, "record_termux_pkg_error", lambda *a, **k: records.append((a, k)))
    monkeypatch.setattr(nightly.hermes_notify, "notify", lambda title, msg: notices.append(msg) or send_ok)
    _patch_popen(monkeypatch, lambda command, **kwargs: _FakePopen(rc, stdout=stdout))
    code = nightly.main(argv or [])
    return code, records, notices


def test_nightly_records_each_failing_host_and_notifies_once(monkeypatch, tmp_path):
    code, records, notices = _run_nightly(monkeypatch, tmp_path, _UNREACHABLE_AND_FAILED, rc=2)
    assert code == 1
    by_host = {k["host"]: a[0] for a, k in records}
    assert by_host == {"hd8": "unreachable", "s24": "upgrade"}
    assert len(notices) == 1 and "hd8 unreachable" in notices[0] and "s24 failed" in notices[0]

    code, records, notices = _run_nightly(monkeypatch, tmp_path, _UNREACHABLE_AND_FAILED, rc=2)
    assert len(records) == 2 and notices == []

    clean = "PLAY RECAP ***\np7a : ok=5 changed=1 unreachable=0 failed=0\n"
    code, records, notices = _run_nightly(monkeypatch, tmp_path, clean, rc=0)
    assert code == 0 and records == []
    assert len(notices) == 1 and "OK again" in notices[0]


def test_unreachable_only_run_stays_rc0_but_is_recorded(monkeypatch, tmp_path):
    out = 'fatal: [hd8]: UNREACHABLE! => {"msg": "timed out", "unreachable": true}\n...ignoring\n'
    code, records, notices = _run_nightly(monkeypatch, tmp_path, out, rc=0)
    assert code == 0
    assert [(a[0], k["host"]) for a, k in records] == [("unreachable", "hd8")]
    assert len(notices) == 1


def test_nonzero_rc_without_a_host_still_records_one_run_level_error(monkeypatch, tmp_path):
    code, records, notices = _run_nightly(monkeypatch, tmp_path, "ERROR! the playbook could not be parsed", rc=4)
    assert code == 1
    assert len(records) == 1 and records[0][0][0] == "upgrade" and "host" not in records[0][1]
    assert len(notices) == 1 and "did not complete" in notices[0] and "could not be parsed" in notices[0]
    code, records, notices = _run_nightly(monkeypatch, tmp_path, "ERROR! the playbook could not be parsed", rc=4)
    assert notices == []


_HD8_DOWN = 'fatal: [hd8]: UNREACHABLE! => {"msg": "timed out", "unreachable": true}\n...ignoring\n'
_CLEAN = "PLAY RECAP ***\np7a : ok=5 changed=1 unreachable=0 failed=0\n"


def _state(tmp_path):
    return json.loads((tmp_path / "state" / "termux-pkg-nightly.json").read_text(encoding="utf-8"))


def test_run_level_failure_is_not_an_ok_again(monkeypatch, tmp_path):
    """A run that dies before any host ran is not a recovery."""
    _, _, notices = _run_nightly(monkeypatch, tmp_path, _HD8_DOWN, rc=0)
    assert len(notices) == 1 and "hd8 unreachable" in notices[0]

    _, _, notices = _run_nightly(monkeypatch, tmp_path, "ERROR! couldn't resolve module/action", rc=4)
    assert not any("OK again" in n for n in notices)
    assert len(notices) == 1 and "did not complete" in notices[0]
    assert _state(tmp_path)["failing"] == ["hd8:unreachable"]

    _, _, notices = _run_nightly(monkeypatch, tmp_path, _HD8_DOWN, rc=0)
    assert len(notices) == 1 and "runs again" in notices[0] and "hd8 unreachable" in notices[0]
    _, _, notices = _run_nightly(monkeypatch, tmp_path, _HD8_DOWN, rc=0)
    assert notices == []


def test_limited_run_is_not_compared_with_fleet_state(monkeypatch, tmp_path):
    """`HOSTS=s24` must not announce hd8 recovered, nor overwrite the state."""
    _run_nightly(monkeypatch, tmp_path, _HD8_DOWN, rc=0)
    before = _state(tmp_path)
    for argv in (["--limit", "s24"], None):
        if argv is None:
            monkeypatch.setenv("HOSTS", "s24")
        _, _, notices = _run_nightly(monkeypatch, tmp_path, _CLEAN, rc=0, argv=argv)
        assert notices == []
        assert _state(tmp_path) == before
    monkeypatch.delenv("HOSTS")
    _, _, notices = _run_nightly(monkeypatch, tmp_path, "ERROR! broken", rc=4, argv=["--limit", "s24"])
    assert notices == [] and _state(tmp_path) == before


def test_failed_send_does_not_mark_the_change_as_notified(monkeypatch, tmp_path):
    """A dead Hermes gateway must not swallow the alert."""
    _, _, notices = _run_nightly(monkeypatch, tmp_path, _HD8_DOWN, rc=0, send_ok=False)
    assert len(notices) == 1
    assert not (tmp_path / "state" / "termux-pkg-nightly.json").exists()
    _, _, notices = _run_nightly(monkeypatch, tmp_path, _HD8_DOWN, rc=0)
    assert len(notices) == 1 and "hd8 unreachable" in notices[0]
    _, _, notices = _run_nightly(monkeypatch, tmp_path, "ERROR! broken", rc=4, send_ok=False)
    assert len(notices) == 1
    _, _, notices = _run_nightly(monkeypatch, tmp_path, "ERROR! broken", rc=4)
    assert len(notices) == 1 and "did not complete" in notices[0]


def test_notify_reports_whether_the_send_worked(monkeypatch):
    import shutil

    from control.lib import hermes_notify

    monkeypatch.setattr(hermes_notify, "_hermes_bin", lambda: shutil.which("true"))
    assert hermes_notify.notify("t", "m") is True
    monkeypatch.setattr(hermes_notify, "_hermes_bin", lambda: shutil.which("false"))
    assert hermes_notify.notify("t", "m") is False
    monkeypatch.setattr(hermes_notify, "_hermes_bin", lambda: "/nonexistent/hermes")
    assert hermes_notify.notify("t", "m") is False


def test_broken_secretspec_boundary_is_recorded_and_notified(monkeypatch, tmp_path):
    """BoundaryUnavailable must record telemetry and notify Hermes once."""
    from control.lib import secretspec_exec as boundary

    def broken():
        raise boundary.BoundaryUnavailable("/var/db/sudo-secretspec exists but sudo-secretspec is not on PATH.")

    monkeypatch.setattr(boundary, "boundary_available", broken)
    code, records, notices = _run_nightly(monkeypatch, tmp_path, "", rc=0)
    assert code == 2
    assert len(records) == 1 and records[0][0][0] == "preflight" and "not on PATH" in records[0][0][1]
    assert len(notices) == 1 and "did not complete (preflight:" in notices[0]
    _, records, notices = _run_nightly(monkeypatch, tmp_path, "", rc=0)
    assert len(records) == 1 and notices == []


def test_every_early_return_records_and_notifies_once(monkeypatch, tmp_path):
    """Lock, timeout, missing binary and preflight paths record and notify once."""
    from control.lib.ansible_context import AnsibleConfigError

    def raising(exc):
        def run(command, **kwargs):
            raise exc

        return run

    cases = {
        "timeout": (raising(sp.TimeoutExpired("ansible-playbook", 1)), 2, "upgrade", "timed out"),
        "missing": (raising(FileNotFoundError("ansible-playbook")), 2, "preflight", "not found on PATH"),
    }
    for name, (run, want_rc, phase, text) in cases.items():
        state_dir = tmp_path / name
        for attempt in (1, 2):
            context = AnsibleContext(
                config=state_dir / "ansible.cfg",
                inventory=state_dir / "hosts.yml",
                collections_path=state_dir / "collections",
                source="site overlay",
            )
            records, notices = [], []
            monkeypatch.setattr(nightly, "resolve_ansible_context", lambda repo, c=context: c)
            monkeypatch.setattr(nightly, "resolved_env", lambda repo: {"PATH": "/usr/bin:/bin"})
            monkeypatch.setattr(nightly, "require_inventory", lambda selected: None)
            monkeypatch.setattr(nightly, "LOG_DIR", state_dir / "logs")
            monkeypatch.setattr(nightly, "LOG", state_dir / "logs" / "nightly.log")
            monkeypatch.setattr(nightly, "STATE_PATH", state_dir / "state.json")
            monkeypatch.setattr(nightly, "trim_log", lambda: None)
            monkeypatch.setattr(nightly, "CHECK_UPDATES", Path("/nonexistent/check_termux_pkg_updates.py"))
            monkeypatch.setattr(nightly, "record_termux_pkg_error", lambda *a, **k: records.append((a, k)))
            monkeypatch.setattr(nightly.hermes_notify, "notify", lambda title, msg: notices.append(msg) or True)
            _patch_popen(monkeypatch, run)
            assert nightly.main([]) == want_rc, name
            assert len(records) == 1 and records[0][0][0] == phase, name
            if attempt == 1:
                assert len(notices) == 1 and "did not complete" in notices[0] and text in notices[0], name
            else:
                assert notices == [], name

    def bad_context(repo):
        raise AnsibleConfigError("no inventory for this site")

    code, records, notices = _run_nightly(monkeypatch, tmp_path, "", rc=0)
    monkeypatch.setattr(nightly, "resolve_ansible_context", bad_context)
    assert notices == []
    assert nightly.main([]) == 2
    assert len(notices) == 1 and "did not complete (preflight:" in notices[0] and "no inventory" in notices[0]
    assert records[-1][0][0] == "preflight"

    notices.clear()
    monkeypatch.setattr(nightly, "STATE_PATH", tmp_path / "quiet" / "state.json")
    assert nightly.main(["--limit", "s24"]) == 2
    assert nightly.main(["--check"]) == 2
    assert notices == []


def test_lock_held_nightly_notifies_once_with_a_stable_text(monkeypatch, tmp_path):
    """The lock message names the holder; the notice must not."""
    notices = []
    _run_nightly(monkeypatch, tmp_path, _CLEAN, rc=0)
    monkeypatch.setattr(nightly.hermes_notify, "notify", lambda title, msg: notices.append(msg) or True)
    for holder in ("deploy_fleet.py s24", "deploy_fleet.py p7a"):
        with nightly.fleet_lock(holder):
            assert nightly.main([]) == 3
    assert len(notices) == 1 and "lock" in notices[0] and "skipped" in notices[0]
    assert "s24" not in notices[0]


# ── #310 part 2: per-host result rows, a run heartbeat, a stale index ─────


def test_conftest_keeps_telemetry_out_of_the_live_stats_dir(tmp_path):
    import stats

    assert stats.STATS_DIR == tmp_path / "stats"

    from control.lib import stats as stats_pkg

    assert stats_pkg.termux_pkg_path() == tmp_path / "stats" / "termux_pkg.jsonl"


def test_a_failed_telemetry_write_is_not_a_host_failure(monkeypatch, tmp_path):
    """The delegated result write failing must not count the host as failed."""
    monkeypatch.setattr(nightly, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(nightly, "LOG", tmp_path / "logs" / "nightly.log")
    out = (
        'fatal: [s24 -> localhost]: UNREACHABLE! => {"msg": "Failed to create temporary directory"}\n'
        "...ignoring\n"
        'fatal: [s24 -> localhost]: FAILED! => {"msg": "Destination directory does not exist"}\n'
    )
    assert nightly.parse_host_failures(out) == {}
    assert "telemetry write for s24 failed" in (tmp_path / "logs" / "nightly.log").read_text(encoding="utf-8")


def test_parse_recap_hosts_lists_every_covered_host():
    assert nightly.parse_recap_hosts(_UNREACHABLE_AND_FAILED) == ["hd8", "p7a", "s24"]


def test_host_outcomes_failure_wins_and_disabled_hosts_are_skipped():
    results = {
        "p7a": {
            "changed": True,
            "upgraded_packages": ["openssh 10.2p1-1"],
            "started": "2026-10-09T08:15:00Z",
            "finished": "2026-10-09T08:16:30Z",
        },
        "s24": {"changed": False},
        "t2e": {"changed": False, "index_update_failed": True},
    }
    failures = {"s24": {"status": "failed", "error": "boom"}, "hd8": {"status": "unreachable", "error": "timed out"}}
    out = nightly.host_outcomes(["hd8", "p7a", "s24", "t2e", "x1"], results, failures)
    assert {h: o.status for h, o in out.items()} == {
        "hd8": "unreachable",
        "p7a": "changed",
        "s24": "failed",
        "t2e": "ok",
        "x1": "skipped",
    }
    assert out["p7a"].duration_s == 90.0 and out["p7a"].upgraded_packages == ["openssh 10.2p1-1"]
    assert out["s24"].error == "boom"
    assert out["t2e"].error == nightly.STALE_INDEX_ERROR
    assert nightly.stale_index_hosts(out) == {"t2e": {"status": "stale_index", "error": nightly.STALE_INDEX_ERROR}}


_TWO_HOSTS_OK = (
    "PLAY RECAP ***\np7a : ok=7 changed=1 unreachable=0 failed=0\nt2e : ok=7 changed=0 unreachable=0 failed=0\n"
)


def _run_with_results(monkeypatch, tmp_path, stdout, files, argv=None, rc=0):
    seen = {}
    rows = {"error": [], "result": [], "run": []}

    def fake_popen(command, **kwargs):
        seen["command"] = command
        extra = [json.loads(a) for a in command if a.startswith("{") and "stayturgid_termux_pkg_result_dir" in a]
        if extra:
            seen["dir"] = Path(extra[0]["stayturgid_termux_pkg_result_dir"])
            for host, data in files.items():
                (seen["dir"] / f"{host}.json").write_text(json.dumps({"host": host, **data}), encoding="utf-8")
        return _FakePopen(rc, stdout=stdout)

    context = AnsibleContext(
        config=tmp_path / "site" / "ansible.cfg",
        inventory=tmp_path / "site" / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="site overlay",
    )
    monkeypatch.setattr(nightly, "resolve_ansible_context", lambda repo: context)
    monkeypatch.setattr(nightly, "resolved_env", lambda repo: {"PATH": "/usr/bin:/bin"})
    monkeypatch.setattr(nightly, "require_inventory", lambda selected: None)
    monkeypatch.setattr(nightly, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(nightly, "LOG", tmp_path / "logs" / "nightly.log")
    monkeypatch.setattr(nightly, "STATE_PATH", tmp_path / "state" / "termux-pkg-nightly.json")
    monkeypatch.setattr(nightly, "trim_log", lambda: None)
    monkeypatch.setattr(nightly, "CHECK_UPDATES", Path("/nonexistent/check_termux_pkg_updates.py"))
    _patch_popen(monkeypatch, fake_popen)
    monkeypatch.setattr(nightly, "record_termux_pkg_error", lambda *a, **k: rows["error"].append((a, k)))
    monkeypatch.setattr(nightly, "record_termux_pkg_result", lambda *a, **k: rows["result"].append((a, k)))
    monkeypatch.setattr(nightly, "record_termux_pkg_run", lambda *a, **k: rows["run"].append((a, k)))
    notices: list[str] = []
    monkeypatch.setattr(nightly.hermes_notify, "notify", lambda title, msg: notices.append(msg) or True)
    code = nightly.main(argv or [])
    return code, seen, rows, notices


def test_every_host_gets_a_result_row_and_the_run_a_heartbeat(monkeypatch, tmp_path):
    files = {
        "p7a": {"changed": True, "upgraded_packages": ["openssh 10.2p1-1"], "index_update_failed": False},
        "t2e": {"changed": False, "upgraded_packages": [], "index_update_failed": False},
    }
    code, seen, rows, notices = _run_with_results(monkeypatch, tmp_path, _TWO_HOSTS_OK, files)
    assert code == 0
    by_host = {a[0]: (a[1], k["changed"], k["upgraded_packages"]) for a, k in rows["result"]}
    assert by_host == {"p7a": ("changed", True, ["openssh 10.2p1-1"]), "t2e": ("ok", False, [])}
    assert len({k["run_id"] for _, k in rows["result"]}) == 1
    ((run_args, run_kw),) = rows["run"]
    assert run_args[0] == rows["result"][0][1]["run_id"]
    assert run_kw["statuses"] == {"changed": 1, "ok": 1} and run_kw["limit"] == "" and run_kw["rc"] == 0
    assert rows["error"] == []
    assert not seen["dir"].exists(), "the per-run result dir must be removed"


def test_stale_index_is_recorded_and_notified_once(monkeypatch, tmp_path):
    files = {
        "p7a": {"changed": False, "index_update_failed": False},
        "t2e": {"changed": False, "index_update_failed": True},
    }
    code, _, rows, notices = _run_with_results(monkeypatch, tmp_path, _TWO_HOSTS_OK, files)
    assert code == 0, "a stale index is not an upgrade failure"
    assert [(a[0], k["host"]) for a, k in rows["error"]] == [("update", "t2e")]
    assert len(notices) == 1 and "t2e stale_index" in notices[0]

    code, _, rows, notices = _run_with_results(monkeypatch, tmp_path, _TWO_HOSTS_OK, files)
    assert len(rows["error"]) == 1 and notices == []


def test_check_run_passes_no_result_dir_and_writes_no_rows(monkeypatch, tmp_path):
    code, seen, rows, _ = _run_with_results(monkeypatch, tmp_path, _TWO_HOSTS_OK, {}, argv=["--check"])
    assert code == 0
    assert "dir" not in seen and not any("stayturgid_termux_pkg_result_dir" in a for a in seen["command"])
    assert rows["result"] == [] and rows["run"] == []


def test_limited_run_still_records_results_with_its_limit(monkeypatch, tmp_path):
    files = {"p7a": {"changed": False}}
    out = "PLAY RECAP ***\np7a : ok=7 changed=0 unreachable=0 failed=0\n"
    code, _, rows, notices = _run_with_results(monkeypatch, tmp_path, out, files, argv=["--limit", "p7a"])
    assert [a[0] for a, _ in rows["result"]] == ["p7a"]
    assert rows["run"][0][1]["limit"] == "p7a"
    assert notices == []


def test_no_temp_dir_still_runs_the_upgrade(monkeypatch, tmp_path):
    """A failed mkdtemp must not crash before the upgrade."""

    def no_tmp(*a, **k):
        raise OSError("No space left on device")

    monkeypatch.setattr(nightly.tempfile, "mkdtemp", no_tmp)
    code, seen, rows, _ = _run_with_results(monkeypatch, tmp_path, _TWO_HOSTS_OK, {"p7a": {"changed": True}})
    assert code == 0 and "command" in seen
    assert not any("stayturgid_termux_pkg_result_dir" in a for a in seen["command"])
    assert rows["result"] == [] and rows["run"] == []


# ── Hardening: safe I/O, JSON gate, subprocess guards, validation, sanitizer ──


class _SubStr(str):
    pass


def test_safe_read_rejects_symlink_fifo_oversize_and_bad_utf8(tmp_path):
    real = tmp_path / "real.json"
    real.write_text('{"ok": true}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(OSError):
        nightly._safe_read_text(link, max_bytes=1024)

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        nightly._safe_read_text(fifo, max_bytes=1024)

    big = tmp_path / "big.json"
    big.write_text("x" * 200, encoding="utf-8")
    with pytest.raises(ValueError):
        nightly._safe_read_text(big, max_bytes=100)

    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        nightly._safe_read_text(bad, max_bytes=1024)


def test_read_host_results_skips_symlinks_and_bad_hosts(tmp_path):
    good = tmp_path / "good"
    good.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"host": "s24", "changed": True}), encoding="utf-8")
    (good / "s24.json").symlink_to(outside)
    (good / "badhost.json").write_text(json.dumps({"host": "../evil", "changed": False}), encoding="utf-8")
    (good / "opt.json").write_text(json.dumps({"host": "-flag", "changed": False}), encoding="utf-8")
    (good / "p7a.json").write_text(json.dumps({"host": "p7a", "changed": False}), encoding="utf-8")
    results = nightly.read_host_results(good)
    assert list(results) == ["p7a"]

    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(good)
    assert nightly.read_host_results(link_dir) == {}


def test_atomic_write_mode_and_dir_fsync_errnos(monkeypatch, tmp_path):
    target = tmp_path / "state.json"
    nightly._atomic_write_text(target, '{"ok": true}\n', mode=0o600)
    assert target.read_text(encoding="utf-8") == '{"ok": true}\n'
    assert (target.stat().st_mode & 0o777) == 0o600

    real_fsync = os.fsync
    for name in ("EINVAL", "EROFS", "EBADF", "ENOTSUP", "EOPNOTSUPP"):
        code = getattr(errno, name, None)
        if code is None:
            continue

        def ignorable(fd, _c=code):
            if os.fstat(fd).st_mode & 0o040000:
                raise OSError(_c, name)
            return real_fsync(fd)

        monkeypatch.setattr(nightly.os, "fsync", ignorable)
        nightly._atomic_write_text(target, f'{{"ok": "{name}"}}\n', mode=0o600)

    for name in ("EIO", "ENOSPC"):
        code = getattr(errno, name)

        def fatal(fd, _c=code):
            if os.fstat(fd).st_mode & 0o040000:
                raise OSError(_c, name)
            return real_fsync(fd)

        monkeypatch.setattr(nightly.os, "fsync", fatal)
        with pytest.raises(OSError) as excinfo:
            nightly._atomic_write_text(target, '{"ok": false}\n', mode=0o600)
        assert excinfo.value.errno == code


def test_safe_append_and_trim_log(monkeypatch, tmp_path):
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    log_path = log_dir / "nightly.log"
    real = tmp_path / "other"
    real.write_text("x", encoding="utf-8")
    link = log_dir / "link.log"
    link.symlink_to(real)
    with pytest.raises(OSError):
        nightly._safe_append_line(link, "hello\n")

    monkeypatch.setattr(nightly, "LOG_DIR", log_dir)
    monkeypatch.setattr(nightly, "LOG", log_path)
    monkeypatch.setattr(nightly, "MAX_LOG_LINES", 5)
    log_path.write_text("".join(f"line {i}\n" for i in range(10)), encoding="utf-8")
    nightly.trim_log()
    assert log_path.read_text(encoding="utf-8").splitlines() == [f"line {i}" for i in range(5, 10)]
    assert (log_path.stat().st_mode & 0o777) == 0o600

    log_path.write_bytes(b"\xff\xfe\n")
    nightly.trim_log()  # strict UTF-8 failure must leave log untouched
    assert log_path.read_bytes() == b"\xff\xfe\n"


def test_safe_json_loads_gates():
    assert nightly._safe_json_loads('{"a": [1, 2.5, true, null]}') == {"a": [1, 2.5, True, None]}
    with pytest.raises(ValueError):
        nightly._safe_json_loads("[" * 5000 + "]" * 5000)
    with pytest.raises(ValueError):
        nightly._safe_json_loads("[" + ",".join(["1"] * 100) + "]", max_nodes=20)
    with pytest.raises(ValueError):
        nightly._safe_json_loads('{"a": "' + "x" * 200 + '"}', max_bytes=100)
    with pytest.raises(ValueError):
        nightly._safe_json_loads('{"a": 1, "a": 2}')
    with pytest.raises(ValueError):
        nightly._safe_json_loads('{"a": 1, "\\u0061": 2}')
    for bad in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}', '{"a": 1e9999}', '{"a": -1e9999}'):
        with pytest.raises(ValueError):
            nightly._safe_json_loads(bad)
    with pytest.raises(ValueError):
        nightly._safe_json_loads(_SubStr('{"a": 1}'))
    with pytest.raises(ValueError):
        nightly._safe_json_loads('{"a": [1, 2}')
    for bad_surrogate in (
        '{"a": "\ud800"}',
        '{"a": "\udfff"}',
        '{"a": "\\uD800"}',
        '{"a": "\\uDC00"}',
        '{"a": "\\udfff"}',
        '{"\\uD800": 1}',
        '["\\uDC00"]',
        '"\\uD800"',
        '{"a": "\\uD83D\\u0041"}',
        '{"a": "\\uDE00\\uD83D"}',
        '{"a": "\\uD83D\\uD83D"}',
    ):
        with pytest.raises(ValueError):
            nightly._safe_json_loads(bad_surrogate)
    assert nightly._safe_json_loads('{"emoji": "\\uD83D\\uDE00"}') == {"emoji": "\U0001f600"}
    assert nightly._safe_json_loads('{"lit": "\\\\uD800"}') == {"lit": "\\uD800"}


def test_subprocess_bounded_capture_timeout_killpg_and_env(monkeypatch, tmp_path):
    res = nightly._run_command_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.write('A' * 5000); sys.stderr.write('B' * 5000)"],
        cwd=tmp_path,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path)},
        timeout=5,
        max_stdout_bytes=128,
        max_stderr_bytes=64,
    )
    assert res.returncode == 0
    assert len(res.stdout) == 128 and res.stdout_truncated is True
    assert len(res.stderr) == 64 and res.stderr_truncated is True

    with pytest.raises(sp.TimeoutExpired):
        nightly._run_command_bounded(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=tmp_path,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            timeout=0.15,
        )

    killed: list[tuple[int, int]] = []
    monkeypatch.setattr(nightly.os, "killpg", lambda pid, sig: killed.append((pid, sig)))
    for bad_pid in (0, -1, 1, False, None):
        fake_bad: Any = type("_BadProc", (), {"pid": bad_pid})()
        assert nightly._terminate_process_group(fake_bad) is False
    assert killed == []

    def deny(pid, sig):
        raise PermissionError(errno.EPERM, "denied")

    monkeypatch.setattr(nightly.os, "killpg", deny)

    class _PermProc:
        pid = 99999

        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    fake_perm: Any = _PermProc()
    assert nightly._terminate_process_group(fake_perm) is False

    env = nightly._build_subprocess_env(
        {
            "PATH": "/usr/bin",
            "HOME": str(tmp_path),
            "ANSIBLE_CONFIG": "/cfg/ansible.cfg",
            "STAYTURGID_ROOT": str(tmp_path),
            "LD_PRELOAD": "/evil.so",
            "PYTHONPATH": "/evil",
            "SECRETSPEC_FILE": "/alt",
            "AWS_SECRET_ACCESS_KEY": _join("fake", "aws", "val"),
            "ANSIBLE_VAULT_PASSWORD_FILE": "/vault",
        },
        extra_path_prefix="/opt/homebrew/bin:/usr/local/bin",
    )
    assert env["ANSIBLE_CONFIG"] == "/cfg/ansible.cfg"
    assert env["STAYTURGID_ROOT"] == str(tmp_path)
    assert env["PATH"].startswith("/opt/homebrew/bin:/usr/local/bin:")
    for blocked in (
        "LD_PRELOAD",
        "PYTHONPATH",
        "SECRETSPEC_FILE",
        "AWS_SECRET_ACCESS_KEY",
        "ANSIBLE_VAULT_PASSWORD_FILE",
    ):
        assert blocked not in env


def test_validation_rejects_injection_traversal_and_bad_chars(monkeypatch, tmp_path):
    bad_strings = [
        _SubStr("s24"),
        "s24\x00",
        "s24\x1b[31m",
        "s24\n",
        "s24\u202e",
        "s24\u200b",
        "s24\u2028",
        "s24\u2029",
        "s24\ud800",
        "-e",
        "--limit",
        "../s24",
        "a/b",
        "a\\b",
        "a..b",
    ]
    for item in bad_strings:
        with pytest.raises(ValueError):
            nightly._validate_host(item)
        with pytest.raises(ValueError):
            nightly._validate_package_name(item)

    assert nightly._validate_package_entry("openssh 10.2p1-1") == "openssh 10.2p1-1"
    with pytest.raises(ValueError):
        nightly._validate_package_entry("openssh -bad")
    with pytest.raises(ValueError):
        nightly._validate_package_entry("openssh ../1.0")
    assert nightly.host_outcomes(
        ["p7a"],
        {"p7a": {"changed": True, "upgraded_packages": ["openssh 10.2p1-1", "-evil", "../x", 123, "ok\x00"]}},
        {},
    )["p7a"].upgraded_packages == ["openssh 10.2p1-1"]

    for bad_home in ("", "relative/home", str(tmp_path / ".." / "x"), str(tmp_path) + "\x00"):
        with pytest.raises(ValueError):
            nightly._validate_home({"HOME": bad_home})

    monkeypatch.setenv("HOME", "relative/home")
    assert nightly.main(["--check"]) == 2
    monkeypatch.setenv("HOME", str(tmp_path))

    for bad_limit in ("", "-e", "--extra-vars=x", "s24,../evil"):
        assert nightly.main(["--check", f"--limit={bad_limit}"]) == 2
    with pytest.raises(SystemExit) as excinfo:
        nightly.main(["--check", "--limit", "-e"])
    assert excinfo.value.code == 2

    monkeypatch.setenv("HOSTS", "s24,-bad")
    assert nightly.main(["--check"]) == 2
    monkeypatch.delenv("HOSTS")

    monkeypatch.setenv("STAYTURGID_TERMUX_PKG_TIMEOUT", "0")
    assert nightly.main(["--check"]) == 2
    monkeypatch.setenv("STAYTURGID_TERMUX_PKG_TIMEOUT", "abc")
    assert nightly.main(["--check"]) == 2
    monkeypatch.delenv("STAYTURGID_TERMUX_PKG_TIMEOUT")


def test_sanitizer_covers_all_required_patterns_and_idempotency():
    pw = _join("s3cr", "3tP", "ass!")
    tok = _join("t0k", "9x8", "z7q", "5w3")
    key = _join("k9y", "4m2", "p6r", "8v1")
    hook = _join("https://", "hooks.", "slack", ".com/", "services/", "T000", "AAA", "/B000", "BBB/", "f00", "b4r")
    pem = _join(
        "-----BEG",
        "IN RSA PRI",
        "VATE KEY-----\nMI",
        "IE",
        "fakeBody123\n-----E",
        "ND RSA PRI",
        "VATE KEY-----",
    )
    pem_trunc = _join("-----BEG", "IN PRIVATE", " KEY-----\n", "truncated", "SecretBody")
    gh_tok = _join("gh", "p_", "a1b2c3d4e5f6g7h8i9j0k1l2")
    gh_pat = _join("github_", "pat_", "11AA22BB33CC44DD55EE66FF")
    aws_ak = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    aws_as = _join("AS", "IA", "IOSFODNN7EXAMPLE")
    jwt = _join("eyJ", "hbGciOiJIUzI1NiJ9.", "eyJ", "zdWIiOiIxMjM0NTYifQ.", "sig", "nature123456")
    sk_proj = _join("sk-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWx")
    sk_ant = _join("sk-", "ant-", "api03-AbCdEfGhIjKlMnOpQrSt")
    xai_tok = _join("xa", "i-", "AbCdEfGhIjKlMnOpQrStUvWx")
    glpat = _join("gl", "pat-", "AbCdEfGhIjKlMnOp.01.xyz123")
    ya29 = _join("ya", "29.", "a0AfH6SMB_xyz-123456.7890")
    hf_tok = _join("hf", "_", "AbCdEfGhIjKlMnOpQrStUvWx")
    npm_tok = _join("np", "m_", "AbCdEfGhIjKlMnOpQrStUvWx")
    discord_tok = _join("MTAw", "MTIzNDU2Nzg5MDEyMzQ1Ng", ".", "GhIjKl", ".", "AbCdEfGhIjKlMnOpQrStUvWxYz01234")
    discord_mfa = _join("mf", "a.", "A" * 45, "B" * 20)
    st_live = _join("sk_", "live_", "51AbCdEfGhIjKlMnOpQrStUv")
    sigv4_cred = _join("AK", "IA", "IOSFODNN7EXAMPLE/20261221/us-east-1/s3/aws4_request")
    sigv4_sig = _join("0123456789abcdef", "0123456789abcdef", "0123456789abcdef", "0123456789abcdef")

    ansi_out = nightly._sanitize_text("\x1b[31merr\x1b[0m\x1b]0;title\x07\x9b32m\x85\u202eok", preserve_newlines=True)
    assert "\x1b" not in ansi_out
    assert "\x9b" not in ansi_out
    assert "\x85" not in ansi_out
    assert "\u202e" not in ansi_out
    assert "err" in ansi_out and "ok" in ansi_out
    assert nightly._sanitize_text(ansi_out, preserve_newlines=True) == ansi_out

    cases = [
        (pem, ("fakeBody123",)),
        (pem_trunc, ("truncated", "SecretBody")),
        (f"Authorization: Bearer {tok}", (tok,)),
        (f"Authorization: Basic {tok}", (tok,)),
        (f'Authorization: Digest username="u", response="{tok}"', (tok,)),
        (f'Authorization: Hawk id="id1", mac="{tok}"', (tok,)),
        (f'Hawk id="id1", ts="123", nonce="n1", mac="{tok}"', (tok,)),
        (f"Authorization: CustomScheme {tok}", (tok,)),
        (f'{{"Authorization": "Bearer {tok}", "ok": 1}}', (tok,)),
        (f"{{'Authorization': 'Basic {tok}'}}", (tok,)),
        (f'Authorization: "Bearer {tok}"', (tok,)),
        (f'{{\\"Authorization\\": \\"Bearer {tok}\\"}}', (tok,)),
        (f"Cookie: sid={tok}; csrf={key}", (tok, key)),
        (f"Set-Cookie: sid={tok}; HttpOnly", (tok,)),
        (f"X-API-Key: {key}", (key,)),
        (f"X-Auth-Token: {tok}", (tok,)),
        (f"PRIVATE-TOKEN: {tok}", (tok,)),
        (f"X-Amz-Security-Token: {tok}", (tok,)),
        (_join("https://s3.example.com/obj?X-Amz-Security-Token=", tok), (tok,)),
        (_join("https://s3.example.com/obj?X-Amz-Signature=", sigv4_sig), (sigv4_sig,)),
        (_join("https://storage.example.com/obj?X-Goog-Signature=", sigv4_sig), (sigv4_sig,)),
        (_join("https://bucket.example.com/obj?x%2damz%2dsignature=", sigv4_sig), (sigv4_sig,)),
        (_join("https://bucket.example.com/obj?sig=", tok), (tok,)),
        (_join("https://app.example.com/callback?code=", tok, "&state=xyz"), (tok,)),
        (_join("https%3A%2F%2Fapp.example.com%2Fcb%3Fcode%3D", tok, "%26state%3Dxyz"), (tok,)),
        (
            _join(
                "AWS4-HMAC-SHA256 ",
                "Creden",
                "tial=",
                sigv4_cred,
                ", SignedHeaders=host;x-amz-date, ",
                "Signa",
                "ture=",
                sigv4_sig,
            ),
            (sigv4_cred, sigv4_sig),
        ),
        (f"https://api.example.com/v1?key={key}&ok=1", (key,)),
        (f"https://{tok}/@host/path", (tok,)),
        (_join("connect failed: ", "ali", "ce", ":", pw, "@db.example.com:5432/app"), (pw, "alice:")),
        (_join("ali", "ce", ":p@", "ss", "@api.example.com/v1"), ("p@ss", "alice:")),
        (_join("ali", "ce", ":", pw, "@[::1]:8080/x"), (pw,)),
        (_join("https%3A%2F%2F", "ali", "ce", "%3A", pw, "%40api.example.com%2Fv1"), (pw, "alice")),
        (_join("https%3a%2f%2f", "ali", "ce", "%3a", pw, "%40api.example.com%2fv1"), (pw, "alice")),
        (_join("https%253A%252F%252F", "ali", "ce", "%253A", pw, "%2540api.example.com%252Fv1"), (pw, "alice")),
        (_join("https%253a%252f%252f", "ali", "ce", "%253a", pw, "%2540api.example.com%252fv1"), (pw, "alice")),
        (_join("https://", "ali", "ce", ":", pw, "%40api.example.com/v1"), (pw, "alice")),
        ("https://user:/@host/path", ("user:/@",)),
        ("https://:/@host/path", (":/@",)),
        (f"https://example.com/?api%5fkey={key}&access%255ftoken={tok}", (key, tok)),
        (f"https://example.com/app/page;jsessionid={tok}/next", (tok,)),
        (f"foo%23token={tok} bar%2523api_key={key}", (tok, key)),
        (f"?access%5ftoken={tok} access%255ftoken%3d{key}", (tok, key)),
        (f"token=//{tok} api_key=//{key} next=//u:{pw}@host/", (tok, key, pw)),
        (f"Authorization: [REDACTED] {tok}", (tok,)),
        (f'Authorization: "[REDACTED]" "{tok}"', (tok,)),
        (f'{{"Authorization": "[REDACTED]\\" {tok}"}}', (tok,)),
        (f'{{\\"Authorization\\": \\"[REDACTED]\\\\\\" {tok}\\"}}', (tok,)),
        (f"https://[REDACTED]//{pw}@host/", (pw,)),
        (f"https://[REDACTED] {tok}@host/", (tok,)),
        (f"https://[REDACTED] {tok} @host/", (tok,)),
        (f"https://[REDACTED]// {tok}@host/", (tok,)),
        (f"https://[REDACTED] // {tok}@host/", (tok,)),
        (f"//[REDACTED] {tok}@host/", (tok,)),
        (f"// [REDACTED] {tok}@host/", (tok,)),
        (f"token=//[REDACTED] {tok}", (tok,)),
        (f"token=// [REDACTED] {tok}", (tok,)),
        (f"https%3A%2F%2F[REDACTED]%20{tok}%40host/", (tok,)),
        (f"https://[REDACTED]@first@{pw}@host/", (pw,)),
        (f"https://[REDACTED]/{tok}@host/", (tok,)),
        (f"https://[REDACTED]]{pw}@host/", (pw,)),
        (f"token=[REDACTED]]{tok}", (tok,)),
        (f"token=[[{tok}]]", (tok,)),
        (f"Authorization: Bearer [[{tok}]]", (tok,)),
        (f"cmd --token {tok}", (tok,)),
        (f'cmd --token "{tok}"', (tok,)),
        (f"cmd --token={tok}", (tok,)),
        (f"cmd --api-key {key}", (key,)),
        (f"cmd --api_key {key}", (key,)),
        (f"cmd --api-key={key}", (key,)),
        (f"cmd --password {pw}", (pw,)),
        (f"cmd --password={pw}", (pw,)),
        (_join("cu", "rl", " -u ", "ali", "ce", ":", pw, " https://api.example.com"), (pw, "alice:")),
        (_join("cu", "rl", ' -u "', "ali", "ce", ":", pw, '" https://api.example.com'), (pw,)),
        (_join("cu", "rl", ' -u"', "ali", "ce", ":", pw, '" https://api.example.com'), (pw,)),
        (_join("cu", "rl", " --us", "er ", "ali", "ce", ":", pw, " https://api.example.com"), (pw,)),
        (_join("cu", "rl", " --us", "er=", "ali", "ce", ":", pw, " https://api.example.com"), (pw,)),
        (_join("cu", "rl", " -U ", "ali", "ce", ":", pw, " https://api.example.com"), (pw,)),
        (hook, ("f00b4r",)),
        (f"Authorization: Bearer {tok}\n  continuation_{key}\nX-Ok: 1", (tok, key)),
        (f"Authorization: Bearer {tok}\r\n  continuation_{key}\r\nX-Ok: 1", (tok, key)),
        (f"a={gh_tok} b={gh_pat} c={aws_ak} d={aws_as} e={jwt}", (gh_tok, gh_pat, aws_ak, aws_as, jwt)),
        (
            f"p1={sk_proj} p2={sk_ant} p3={xai_tok} p4={glpat}. p5={ya29}. p6={hf_tok} p7={npm_tok}",
            (sk_proj, sk_ant, xai_tok, glpat, ya29, hf_tok, npm_tok),
        ),
        (f"d1={discord_tok} d2={discord_mfa} s1={st_live}", (discord_tok, discord_mfa, st_live)),
    ]
    for raw, secrets in cases:
        once = nightly._sanitize_text(raw, preserve_newlines=True)
        twice = nightly._sanitize_text(once, preserve_newlines=True)
        for secret in secrets:
            assert secret not in once, f"leaked {secret!r} in: {once!r}"
        assert once == twice, f"not idempotent: {once!r} != {twice!r}"

    # Ensure ordinary diagnostics remain intact.
    for clean in (
        "apt-get full-upgrade failed: E: Could not get lock",
        "https://packages-cf.termux.dev/apt/termux-main",
        "git@github.com:org/repo.git",
        "contact: alice@example.com",
        "mailto:alice@example.com",
        "exit code=100 failed",
        "ssh -u deploy host.example.com",
        "python3 -u /opt/app/main.py:12",
        "https://[REDACTED]@api.example.com/v1",
        "basic auth failed after 3 retries",
    ):
        assert nightly._sanitize_text(clean) == clean


def test_sanitizer_strict_linear_time_on_stress_inputs():
    stress_inputs = {
        "https_bare_at_50k": "https://" + ("a" * 50_000) + "@",
        "https_ats_up_8k": "https://" + ("a@" * 4_000),
        "enc_https_bare_at_50k": "https%3A%2F%2F" + ("a" * 50_000) + "%40",
        "enc2_https_bare_at_50k": "https%253A%252F%252F" + ("a" * 50_000) + "%2540",
        "auth_red_2700": "Authorization: " + ("[REDACTED] " * 2_700),
        "token_eq_x5000": "token=" * 5_000,
        "50k_pem_hdr": _join("-----BEG", "IN ") + ("A" * 50_000),
        "50k_query": "https://example.com/?" + ("a=1&" * 12_500),
        "50k_eq": "a=" * 25_000,
        "50k_colon": "a:" * 25_000,
        "50k_auth_nl": "Authorization: " + ("\n " * 25_000),
        "50k_cookie": "Cookie: " + ("a=1; " * 10_000),
        "50k_red_sp": "https://" + ("[REDACTED] " * 4_500),
        "50k_bare_at": "a:b@c " * 8_333,
        "50k_dash": "-a " * 16_666,
        "50k_dot_M": ("M" * 24 + ".") * 2_000,
    }
    for name, payload in stress_inputs.items():
        t0 = time.monotonic()
        out = nightly._sanitize_text(payload, preserve_newlines=True)
        elapsed = time.monotonic() - t0
        limit = 0.06 if name in ("50k_eq", "50k_colon") else 0.08
        assert elapsed < limit, f"{name} took {elapsed:.4f}s (limit {limit:.2f}s)"
        assert isinstance(out, str)
