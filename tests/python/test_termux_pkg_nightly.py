"""Tests for control/bin/termux_pkg_nightly.py (site config, telemetry, and hardening)."""

from __future__ import annotations

import errno
import json
import os
import subprocess as sp
import sys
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


def test_sanitize_text_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    from control.lib import diag_redact

    assert nightly._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []

    def spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(nightly, "_shared_sanitize_diagnostic", spy)
    assert nightly._sanitize_text("hello") == "delegated"
    assert nightly._sanitize_text("world", preserve_newlines=False) == "delegated"
    assert nightly._sanitize_text("bounded", preserve_newlines=False, max_len=200) == "delegated"
    assert calls == [
        ("hello", None, False),
        ("world", None, True),
        ("bounded", 200, True),
    ]


def test_sanitize_text_redacts_secrets_strips_controls_and_preserves_benign() -> None:
    from control.lib import diag_redact

    red = diag_redact.REDACTED
    demo_pw = _join("demo_", "pass_", "0000")
    demo_tok = _join("demo_", "tok_", "0000")
    pat_tok = _join("gh", "p_", "a" * 24)
    api_tok = _join("sk-", "proj-", "a" * 24)
    hook = _join("https://", "hooks.", "slack", ".com/", "services/", "T000AAA", "/B000BBB/", "aaaa0000")
    pem = _join(
        "-----BEG",
        "IN RSA PRI",
        "VATE KEY-----\n",
        "AAAA",
        "0000\n-----E",
        "ND RSA PRI",
        "VATE KEY-----",
    )
    auth_hdr = _join("Author", "ization")
    bearer = _join("Bea", "rer")
    curl_u = _join("cu", "rl ", "-", "u ")

    dirty = _join("\x1b[31merr\x1b[0m\x1b]0;title\x07\x9b32m\x85\u202e\u200b\ud800ok\r\nnext")
    multi = nightly._sanitize_text(dirty, preserve_newlines=True)
    for bad in ("\x1b", "\x07", "title", "\x9b", "\x85", "\u202e", "\u200b", "\ud800", "\r"):
        assert bad not in multi
    assert multi == "errok\nnext"
    assert nightly._sanitize_text(multi, preserve_newlines=True) == multi
    assert nightly._sanitize_text(dirty, preserve_newlines=False) == "errok next"

    cases = [
        (pem, "AAAA0000"),
        (_join(auth_hdr, ": ", bearer, " ", demo_tok), demo_tok),
        (_join("https://", "alice:", demo_pw, "@example.com/v1"), demo_pw),
        (_join(curl_u, "alice:", demo_pw, " https://example.com"), demo_pw),
        (_join("pass", "word=", demo_pw), demo_pw),
        (_join("tok=", pat_tok), pat_tok),
        (_join("err ", api_tok), api_tok),
        (hook, "aaaa0000"),
    ]
    for raw, secret in cases:
        once = nightly._sanitize_text(raw, preserve_newlines=True)
        assert once == diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=False)
        assert secret not in once
        assert red in once
        assert nightly._sanitize_text(once, preserve_newlines=True) == once

    trunc = nightly._sanitize_text("ab " + red + " cd", preserve_newlines=False, max_len=7)
    assert trunc == "ab ..."
    assert "[RE" not in trunc

    for benign in (
        "apt-get full-upgrade failed: E: Could not get lock",
        "https://packages-cf.termux.dev/apt/termux-main",
        "git@github.com:org/repo.git",
        "contact: alice@example.com",
        "exit code=100 failed",
        "https://[REDACTED]@api.example.com/v1",
        "basic auth failed after 3 retries",
    ):
        assert nightly._sanitize_text(benign) == benign


def test_parse_log_and_notify_sanitize_ansi_and_secrets(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    demo_tok = _join("demo_", "tok_", "0000")
    auth_hdr = _join("Author", "ization")
    bearer = _join("Bea", "rer")
    ansi_output = (
        f'\x1b[0;31mfatal: [s24]: FAILED! => {{"msg": "auth failed: {auth_hdr}: {bearer} {demo_tok}"}}\x1b[0m\n'
        "\x1b[0;32mp7a\x1b[0m : ok=5 changed=1 unreachable=0 failed=0\n"
    )
    failures = nightly.parse_host_failures(ansi_output)
    assert set(failures) == {"s24"}
    assert failures["s24"]["status"] == "failed"
    assert demo_tok not in failures["s24"]["error"]
    assert "\x1b" not in failures["s24"]["error"]
    assert "[REDACTED]" in failures["s24"]["error"]
    assert nightly.parse_recap_hosts(ansi_output) == ["p7a"]

    log_dir = tmp_path / "logs"
    log_path = log_dir / "nightly.log"
    monkeypatch.setattr(nightly, "LOG_DIR", log_dir)
    monkeypatch.setattr(nightly, "LOG", log_path)
    nightly.log(_join("line1\n\x1b[31m", "tok", "en=", demo_tok, "\x1b[0m"))
    logged = log_path.read_text(encoding="utf-8")
    assert demo_tok not in logged
    assert "\x1b" not in logged
    assert "[REDACTED]" in logged
    assert len(logged.splitlines()) == 1

    notices: list[str] = []

    def _capture_notice(title: str, msg: str) -> bool:
        notices.append(msg)
        return True

    monkeypatch.setattr(nightly, "STATE_PATH", tmp_path / "state" / "state.json")
    monkeypatch.setattr(nightly.hermes_notify, "notify", _capture_notice)
    assert nightly.notify_failure_change({"s24": {"status": "failed", "error": _join("tok", "en=", demo_tok)}}) is True
    assert len(notices) == 1
    assert demo_tok not in notices[0]
    assert "[REDACTED]" in notices[0]
    assert "\n" in notices[0]


def test_subprocess_env_and_precheck_preserve_devices_conf(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    devices_conf = str(tmp_path / "custom-devices.conf")
    env = nightly._build_subprocess_env(
        {
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "STAYTURGID_DEVICES_CONF": devices_conf,
            "LD_PRELOAD": "/evil.so",
            "AWS_SECRET_ACCESS_KEY": _join("fake", "aws", "val"),
        }
    )
    assert env["STAYTURGID_DEVICES_CONF"] == devices_conf
    assert "LD_PRELOAD" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env

    bad_env = nightly._build_subprocess_env({"STAYTURGID_DEVICES_CONF": devices_conf + "\n"})
    assert "STAYTURGID_DEVICES_CONF" not in bad_env

    context = AnsibleContext(
        config=tmp_path / "site" / "ansible.cfg",
        inventory=tmp_path / "site" / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="site overlay",
    )
    fake_check = tmp_path / "check_termux_pkg_updates.py"
    fake_check.write_text("# stub\n", encoding="utf-8")
    seen_envs: list[tuple[list[str], dict[str, str]]] = []

    monkeypatch.setattr(nightly, "resolve_ansible_context", lambda repo: context)
    monkeypatch.setattr(
        nightly,
        "resolved_env",
        lambda repo: {
            "ANSIBLE_CONFIG": str(context.config),
            "STAYTURGID_ROOT": str(repo),
            "STAYTURGID_DEVICES_CONF": devices_conf,
            "PATH": "/usr/bin:/bin",
            "LD_PRELOAD": "/evil.so",
        },
    )
    monkeypatch.setattr(nightly, "require_inventory", lambda selected: None)
    monkeypatch.setattr(nightly, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(nightly, "LOG", tmp_path / "logs" / "nightly.log")
    monkeypatch.setattr(nightly, "trim_log", lambda: None)
    monkeypatch.setattr(nightly, "CHECK_UPDATES", fake_check)

    def fake_popen(command: list[str], **kwargs: Any) -> _FakePopen:
        seen_envs.append((list(command), dict(kwargs["env"])))
        return _FakePopen(0, stdout=_CLEAN)

    _patch_popen(monkeypatch, fake_popen)

    assert nightly.main(["--limit", "s24"]) == 0
    pre_envs = [call_env for cmd, call_env in seen_envs if any("check_termux_pkg_updates.py" in a for a in cmd)]
    assert len(pre_envs) == 1
    assert pre_envs[0]["STAYTURGID_DEVICES_CONF"] == devices_conf
    assert "LD_PRELOAD" not in pre_envs[0]


def test_bounded_capture_retains_tail_when_truncated(tmp_path: Path) -> None:
    res = nightly._run_command_bounded(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('HEAD' + 'A' * 4000 + 'TAIL_END'); "
            "sys.stderr.write('ERR_HEAD' + 'B' * 4000 + 'ERR_TAIL')",
        ],
        cwd=tmp_path,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path)},
        timeout=5,
        max_stdout_bytes=128,
        max_stderr_bytes=64,
    )
    assert res.returncode == 0
    assert res.stdout_truncated is True
    assert res.stderr_truncated is True
    assert len(res.stdout) == 128
    assert res.stdout.endswith("TAIL_END")
    assert "HEAD" not in res.stdout
    assert len(res.stderr) == 64
    assert res.stderr.endswith("ERR_TAIL")
    assert "ERR_HEAD" not in res.stderr


def test_truncated_stdout_marks_incomplete_and_never_announces_false_recovery(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Seed state with a previously failing host.
    code, records, notices = _run_nightly(monkeypatch, tmp_path, _HD8_DOWN, rc=0)
    assert code == 0
    assert len(notices) == 1 and "hd8 unreachable" in notices[0]
    assert _state(tmp_path)["failing"] == ["hd8:unreachable"]

    monkeypatch.setattr(nightly, "_MAX_STDOUT_BYTES", 256)

    # Case 1: Late unreachable host after > limit prefix, with Ansible rc=0.
    # Bounded tail preserves the late fatal line AND truncation marks the run incomplete.
    late_unreachable = (
        ("ok: [p7a]\n" * 40) + _HD8_DOWN + "PLAY RECAP ***\nhd8 : ok=4 changed=0 unreachable=0 failed=0\n"
    )
    code, _, rows, notices = _run_with_results(monkeypatch, tmp_path, late_unreachable, {}, rc=0)
    assert code == 1
    assert any(k.get("host") == "hd8" and a[0] == "unreachable" for a, k in rows["error"])
    assert any("host" not in k and "truncated" in a[1] for a, k in rows["error"])
    assert rows["run"][0][1]["rc"] == 1
    assert not any("OK again" in n for n in notices)
    assert len(notices) == 1 and "did not complete" in notices[0] and "truncated" in notices[0]
    assert _state(tmp_path)["failing"] == ["hd8:unreachable"]

    # Case 2: Early unreachable host evicted before trailing clean output > limit, rc=0.
    # Must NOT announce recovery, must preserve failing state, and must deduplicate the notice.
    early_evicted = _HD8_DOWN + ("ok: [p7a] verbose package output\n" * 20) + _CLEAN
    code, _, rows, notices = _run_with_results(monkeypatch, tmp_path, early_evicted, {"p7a": {"changed": False}}, rc=0)
    assert code == 1
    assert any("host" not in k and "truncated" in a[1] for a, k in rows["error"])
    assert rows["run"][0][1]["rc"] == 1
    assert not any("OK again" in n for n in notices)
    assert notices == []  # deduplicated against the identical truncation notice
    assert _state(tmp_path)["failing"] == ["hd8:unreachable"]

    # Case 3: Subsequent complete, untruncated healthy run announces recovery again.
    code, records, notices = _run_nightly(monkeypatch, tmp_path, _CLEAN, rc=0)
    assert code == 0
    assert records == []
    assert len(notices) == 1 and "runs again" in notices[0] and "OK again" in notices[0]
    assert _state(tmp_path)["failing"] == []


def test_trim_log_handles_oversized_files_safely(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    log_path = log_dir / "nightly.log"
    monkeypatch.setattr(nightly, "LOG_DIR", log_dir)
    monkeypatch.setattr(nightly, "LOG", log_path)

    # Oversized log (> _MAX_LOG_BYTES) with many lines must trim to the last MAX_LOG_LINES.
    monkeypatch.setattr(nightly, "_MAX_LOG_BYTES", 256)
    monkeypatch.setattr(nightly, "MAX_LOG_LINES", 5)
    log_path.write_text("".join(f"line {i:02d} padding-payload\n" for i in range(40)), encoding="utf-8")
    assert log_path.stat().st_size > 256
    nightly.trim_log()
    assert log_path.read_text(encoding="utf-8").splitlines() == [f"line {i:02d} padding-payload" for i in range(35, 40)]
    assert log_path.stat().st_size <= 256
    assert (log_path.stat().st_mode & 0o777) == 0o600

    # Oversized log with fewer lines than MAX_LOG_LINES must still shrink below _MAX_LOG_BYTES.
    monkeypatch.setattr(nightly, "_MAX_LOG_BYTES", 200)
    monkeypatch.setattr(nightly, "MAX_LOG_LINES", 50)
    log_path.write_text("".join(f"wide-{i:02d}-" + ("x" * 40) + "\n" for i in range(10)), encoding="utf-8")
    assert log_path.stat().st_size > 200
    nightly.trim_log()
    kept_wide = log_path.read_text(encoding="utf-8").splitlines()
    assert log_path.stat().st_size <= 200
    assert kept_wide and kept_wide[-1].startswith("wide-09-")

    # Multi-byte UTF-8 lines crossing the seek cut boundary must trim cleanly for all byte alignments.
    monkeypatch.setattr(nightly, "_MAX_LOG_BYTES", 100)
    monkeypatch.setattr(nightly, "MAX_LOG_LINES", 3)
    for pad in range(4):
        log_path.write_text(
            ("p" * pad) + "".join(f"héllo — {i:02d}\n" for i in range(30)),
            encoding="utf-8",
        )
        assert log_path.stat().st_size > 100
        nightly.trim_log()
        assert log_path.read_text(encoding="utf-8").splitlines() == [f"héllo — {i:02d}" for i in range(27, 30)]

    # Single oversized line with no newline must still be bounded.
    log_path.write_text("z" * 300, encoding="utf-8")
    nightly.trim_log()
    assert log_path.stat().st_size <= 100
    assert log_path.read_text(encoding="utf-8") == ""

    # O_NOFOLLOW and S_ISREG checks still protect oversized symlinks and FIFOs.
    real_big = tmp_path / "real-big.log"
    real_big.write_text("".join(f"secret {i:02d}\n" for i in range(40)), encoding="utf-8")
    before_bytes = real_big.read_bytes()
    link_log = log_dir / "symlink.log"
    link_log.symlink_to(real_big)
    monkeypatch.setattr(nightly, "LOG", link_log)
    nightly.trim_log()
    assert link_log.is_symlink()
    assert real_big.read_bytes() == before_bytes

    fifo_log = log_dir / "fifo.log"
    os.mkfifo(fifo_log)
    monkeypatch.setattr(nightly, "LOG", fifo_log)
    nightly.trim_log()
    assert fifo_log.is_fifo()
