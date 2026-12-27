"""Unit tests for control/lib/stats.py."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))

import stats


def _read_jsonl(path):
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_record_event_default_only_goes_to_events_jsonl(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "ROOT", tmp_path)
    monkeypatch.setattr(stats, "STATS_DIR", tmp_path / "stats")

    stats.record_event("connection_path", "p7a", via="adb:1.1.1.1:5555")

    events = _read_jsonl(tmp_path / "stats" / "events.jsonl")
    assert len(events) == 1
    assert events[0]["type"] == "connection_path"
    # soft_health.jsonl must not be touched for unrelated event types.
    assert not (tmp_path / "stats" / "soft_health.jsonl").is_file()


def test_record_event_device_log_failure_rides_soft_health_pipe(tmp_path, monkeypatch):
    """device_log_failure must dual-write to soft_health.jsonl so it reaches
    OpenObserve through the existing Vector file source with no new Vector
    config — Vector's file source only tails soft_health.jsonl (see
    control/site_contract/sync_templates/fragments/vector/stayturgid_sources.yaml.j2)."""
    monkeypatch.setattr(stats, "ROOT", tmp_path)
    monkeypatch.setattr(stats, "STATS_DIR", tmp_path / "stats")

    stats.record_event(
        "device_log_failure",
        "hd8",
        source="watchdog.log",
        severity="ERR",
        message="Tailscale repair FAILED (runtime=down policy=down)",
    )

    events = _read_jsonl(tmp_path / "stats" / "events.jsonl")
    soft_health = _read_jsonl(tmp_path / "stats" / "soft_health.jsonl")
    assert len(events) == 1
    assert len(soft_health) == 1
    assert soft_health[0]["type"] == "device_log_failure"
    assert soft_health[0]["device"] == "hd8"
    assert soft_health[0]["source"] == "watchdog.log"
    assert soft_health[0]["severity"] == "ERR"


def test_record_event_soft_health_still_dual_writes(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "ROOT", tmp_path)
    monkeypatch.setattr(stats, "STATS_DIR", tmp_path / "stats")

    stats.record_event("soft_health", "p7a", port="open")

    soft_health = _read_jsonl(tmp_path / "stats" / "soft_health.jsonl")
    assert len(soft_health) == 1
    assert soft_health[0]["type"] == "soft_health"


# ---------------------------------------------------------------------------
# stayturgid#310: the nightly Termux pkg upgrade's failures used to reach only a
# local log file, so a run of failures was invisible off-host. These assert the
# writer half of the pipeline -- the Vector `file` source tails exactly the path
# termux_pkg_path() returns, so a drift between them silently ships nothing.
# ---------------------------------------------------------------------------


def test_termux_pkg_path_is_created_empty_so_vector_can_attach(tmp_path, monkeypatch):
    """Vector's file source must be able to attach before the first failure."""
    monkeypatch.setattr(stats, "ROOT", tmp_path)
    monkeypatch.setattr(stats, "STATS_DIR", tmp_path / "stats")

    path = stats.termux_pkg_path()

    assert path == tmp_path / "stats" / "termux_pkg.jsonl"
    assert path.is_file()
    assert path.read_text(encoding="utf-8") == ""


def test_record_termux_pkg_error_writes_one_queryable_line(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "ROOT", tmp_path)
    monkeypatch.setattr(stats, "STATS_DIR", tmp_path / "stats")

    stats.record_termux_pkg_error("upgrade", "ssh connect timed out", host="hd8", rc=1)

    rows = _read_jsonl(tmp_path / "stats" / "termux_pkg.jsonl")
    assert len(rows) == 1
    row = rows[0]
    # Each field is one the remap promotes for OpenObserve SQL.
    assert row["type"] == "termux_pkg_error"
    assert row["phase"] == "upgrade"
    assert row["host"] == "hd8"
    assert row["error"] == "ssh connect timed out"
    assert row["rc"] == 1
    assert row["ts"].endswith("Z")


def test_record_termux_pkg_error_appends_rather_than_truncating(tmp_path, monkeypatch):
    """Vector checkpoints byte offsets; a truncating writer would replay or lose."""
    monkeypatch.setattr(stats, "ROOT", tmp_path)
    monkeypatch.setattr(stats, "STATS_DIR", tmp_path / "stats")

    stats.record_termux_pkg_error("lock", "fleet lock held", rc=3)
    stats.record_termux_pkg_error("upgrade", "rc=2 from ansible", rc=2)

    rows = _read_jsonl(tmp_path / "stats" / "termux_pkg.jsonl")
    assert [r["phase"] for r in rows] == ["lock", "upgrade"]


def test_result_and_run_rows_share_the_stream_and_a_run_id(tmp_path, monkeypatch):
    """Healthy hosts get a row too, and each run a heartbeat (#310 part 2)."""
    monkeypatch.setattr(stats, "STATS_DIR", tmp_path / "stats")

    stats.record_termux_pkg_result(
        "p7a", "changed", run_id="abc123", changed=True, upgraded_packages=["openssh 10.2p1-1"], duration_s=90.04, rc=0
    )
    stats.record_termux_pkg_result("hd8", "unreachable", run_id="abc123", error="timed out", rc=0)
    stats.record_termux_pkg_run("abc123", rc=0, duration_s=301.26, statuses={"changed": 1, "unreachable": 1})

    p7a, hd8, run = _read_jsonl(tmp_path / "stats" / "termux_pkg.jsonl")
    assert p7a["type"] == "termux_pkg_result" and p7a["status"] == "changed"
    assert p7a["upgraded_packages"] == ["openssh 10.2p1-1"] and p7a["package_count"] == 1
    assert p7a["duration_s"] == 90.0 and p7a["index_update_failed"] is False
    assert hd8["status"] == "unreachable" and hd8["error"] == "timed out" and "duration_s" not in hd8
    assert run["type"] == "termux_pkg_run" and run["run_id"] == p7a["run_id"] == "abc123"
    assert run["hosts"] == 2 and run["duration_s"] == 301.3 and run["limit"] == ""


def test_record_termux_pkg_error_never_raises(tmp_path, monkeypatch):
    """Telemetry must not be able to break the upgrade job it reports on."""
    monkeypatch.setattr(stats, "ROOT", tmp_path)
    # Point STATS_DIR at a path that cannot be created: a child of a regular file.
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setattr(stats, "STATS_DIR", blocker / "stats")

    stats.record_termux_pkg_error("upgrade", "boom", rc=1)  # must not raise


def test_the_nightly_job_records_every_failure_path(tmp_path):
    """A failure path that only logs is the bug #310 describes. Guard all of them."""
    import re

    src = (REPO / "control/bin/termux_pkg_nightly.py").read_text(encoding="utf-8")
    assert "from control.lib.stats import record_termux_pkg_error" in src
    # Every `return` that signals failure should record telemetry, either
    # directly or through _run_failed(), which records before it notifies
    # (review-2 4.1d routed the early returns through it).
    helper = src.split("def _run_failed(", 1)[1].split("\ndef ", 1)[0]
    assert "record_termux_pkg_error(phase, error, rc=rc)" in helper
    recorded = src.count("record_termux_pkg_error(") - 1 + src.count("_run_failed(") - 1
    assert recorded >= 6, "a failure path in termux_pkg_nightly.py logs without recording telemetry"
    for phase in ('"preflight"', '"lock"', '"upgrade"'):
        assert re.search(r"(record_termux_pkg_error|_run_failed)\(\s*" + phase, src), phase


def test_reingest_tool_uri_derives_from_the_openobserve_base_uri(monkeypatch):
    """ZO_BASE_URI remaps every OpenObserve route, and serverapps.py sets it to
    "/oo" only when a Caddy public host exists. A hardcoded prefix sends the
    recovery tool to a 404 on a host serving at the root -- the same bug class as
    the role's health URL (fixed in b58fdee)."""
    import importlib.util

    path = REPO / "control/tools/native-agent/reingest_soft_health.py"
    src = path.read_text(encoding="utf-8")
    assert '"/oo/api' not in src, "the /oo prefix is hardcoded again"
    assert "OPENOBSERVE_BASE_URI" in src, "URI does not read the base-uri env var"

    def _load():
        spec = importlib.util.spec_from_file_location("_reingest_probe", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    monkeypatch.setenv("OPENOBSERVE_BASE_URI", "")
    assert _load().DEFAULT_URI == "http://127.0.0.1:5080/api/default/soft_health/_json"

    monkeypatch.setenv("OPENOBSERVE_BASE_URI", "/oo")
    assert _load().DEFAULT_URI == "http://127.0.0.1:5080/oo/api/default/soft_health/_json"


def _load_fresh_stats_module(name: str = "_stats_env_probe"):
    import importlib.util

    path = REPO / "control" / "lib" / "stats.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_safe_home_rejects_bad_values_without_pwd_fallback(monkeypatch):
    import pwd

    import pytest

    def _forbid_pwd(*_args, **_kwargs):
        raise AssertionError("pwd fallback must not be called")

    monkeypatch.setattr(pwd, "getpwuid", _forbid_pwd)
    monkeypatch.setattr(pwd, "getpwnam", _forbid_pwd)

    bad_env_homes = [
        None,
        "",
        "   ",
        " /valid/home",
        "/valid/home ",
        "relative/home",
        "~",
        "/valid/\nnewline",
        "/valid/\x1bescape",
        "/valid/\u202ebidi",
        "/valid/\u2066isolate",
        "/valid/\udc80surrogateescape",
        "/valid/\u2028linesep",
    ]
    for bad in bad_env_homes:
        if bad is None:
            monkeypatch.delenv("HOME", raising=False)
        else:
            monkeypatch.setenv("HOME", bad)
        mod = _load_fresh_stats_module()
        assert mod.ROOT is None, f"expected None ROOT for {bad!r}"
        assert mod.STATS_DIR is None, f"expected None STATS_DIR for {bad!r}"
        assert mod.query_events() == []
        mod.record_event("connection_path", "p7a", via="ssh")
        mod.record_termux_pkg_error("upgrade", "boom", rc=1)
        mod.record_termux_pkg_result("p7a", "ok", run_id="r1")
        mod.record_termux_pkg_run("r1", rc=0, duration_s=1.0)
        with pytest.raises(OSError):
            mod.soft_health_path()
        with pytest.raises(OSError):
            mod.termux_pkg_path()

    # NUL and lone high surrogates cannot be inserted via os.putenv on POSIX; verify _safe_home() rejects them directly.
    for fake_home in ("/valid/\x00nul", "/valid/\ud800surrogate"):
        with monkeypatch.context() as mp:
            mp.setattr(stats.os, "environ", {"HOME": fake_home})
            assert stats._safe_home() is None

    monkeypatch.setenv("HOME", "/valid/example-user")
    ok_mod = _load_fresh_stats_module("_stats_env_probe_ok")
    assert ok_mod.ROOT == Path("/valid/example-user/.config/stayturgid")
    assert ok_mod.STATS_DIR == Path("/valid/example-user/.config/stayturgid/stats")


def test_symlink_target_refused_by_paths_append_and_query(tmp_path, monkeypatch):
    stats_dir = tmp_path / "stats"
    stats_dir.mkdir()
    victim = tmp_path / "victim.jsonl"
    victim.write_text('{"ts":"2026-06-01T00:00:00Z","type":"soft_health","device":"p7a"}\n', encoding="utf-8")
    before = victim.read_text(encoding="utf-8")

    for name in (stats.SOFT_HEALTH_JSONL, stats.TERMUX_PKG_JSONL, stats.EVENTS_JSONL):
        (stats_dir / name).symlink_to(victim)

    monkeypatch.setattr(stats, "STATS_DIR", stats_dir)

    assert stats.soft_health_path() == stats_dir / stats.SOFT_HEALTH_JSONL
    assert stats.termux_pkg_path() == stats_dir / stats.TERMUX_PKG_JSONL
    stats._append_jsonl_line(stats_dir / stats.EVENTS_JSONL, {"ts": "2026-06-01T00:00:01Z", "type": "x"})
    stats.record_event("soft_health", "p7a", port="open")
    stats.record_termux_pkg_error("upgrade", "boom", rc=1)
    assert stats.query_events() == []
    assert victim.read_text(encoding="utf-8") == before


def test_symlink_parent_dir_refused_by_paths_append_and_query(tmp_path, monkeypatch):
    real_dir = tmp_path / "real_stats"
    real_dir.mkdir()
    existing = real_dir / stats.EVENTS_JSONL
    existing.write_text('{"ts":"2026-06-01T00:00:00Z","type":"soft_health","device":"p7a"}\n', encoding="utf-8")
    link_dir = tmp_path / "stats_link"
    link_dir.symlink_to(real_dir)

    monkeypatch.setattr(stats, "STATS_DIR", link_dir)

    stats.soft_health_path()
    stats.termux_pkg_path()
    stats._append_jsonl_line(link_dir / stats.EVENTS_JSONL, {"ts": "2026-06-01T00:00:01Z", "type": "x"})
    stats.record_event("soft_health", "p7a", port="open")
    assert stats.query_events() == []
    assert not (real_dir / stats.SOFT_HEALTH_JSONL).exists()
    assert not (real_dir / stats.TERMUX_PKG_JSONL).exists()
    assert len(existing.read_text(encoding="utf-8").splitlines()) == 1


def test_fifo_target_refused_without_blocking(tmp_path, monkeypatch):
    import os

    if not hasattr(os, "mkfifo"):
        return

    stats_dir = tmp_path / "stats"
    stats_dir.mkdir()
    for name in (stats.SOFT_HEALTH_JSONL, stats.TERMUX_PKG_JSONL, stats.EVENTS_JSONL):
        os.mkfifo(stats_dir / name)

    monkeypatch.setattr(stats, "STATS_DIR", stats_dir)

    # With O_NONBLOCK + S_ISREG, none of these may block waiting for a FIFO peer.
    stats.soft_health_path()
    stats.termux_pkg_path()
    stats._append_jsonl_line(stats_dir / stats.EVENTS_JSONL, {"ts": "2026-06-01T00:00:00Z", "type": "x"})
    stats.record_event("soft_health", "p7a", port="open")
    assert stats.query_events() == []


def test_append_and_record_helpers_guard_non_finite_overflow_and_cyclic_values(tmp_path, monkeypatch):
    monkeypatch.setattr(stats, "STATS_DIR", tmp_path / "stats")

    cyclic: dict[str, object] = {}
    cyclic["self"] = cyclic
    target = tmp_path / "stats" / "direct.jsonl"
    stats._append_jsonl_line(target, cyclic)
    stats._append_jsonl_line(target, {"bad": float("nan")})
    stats._append_jsonl_line(target, {"bad": float("inf")})
    stats._append_jsonl_line(target, {"bad": float("-inf")})
    assert not target.exists()

    for bad_duration in (True, False, float("nan"), float("inf"), float("-inf"), 10**400):
        stats.record_termux_pkg_result(
            "p7a",
            "ok",
            run_id="r1",
            duration_s=bad_duration,
        )
        stats.record_termux_pkg_run(
            "r1",
            rc=0,
            duration_s=bad_duration,
            statuses={"ok": 1, "bad_bool": True, "bad_huge": 10**400, "bad_nan": float("nan")},
        )

    pkg_raw = (tmp_path / "stats" / stats.TERMUX_PKG_JSONL).read_text(encoding="utf-8")
    assert "NaN" not in pkg_raw and "Infinity" not in pkg_raw
    pkg_rows = [stats._loads_strict_json(line) for line in pkg_raw.splitlines()]
    assert len(pkg_rows) == 12
    for row in pkg_rows:
        assert isinstance(row, dict)
        assert "duration_s" not in row
        if row["type"] == "termux_pkg_run":
            assert row["statuses"] == {"ok": 1}
            assert row["hosts"] == 1

    # Cyclic object inside upgraded_packages must never raise.
    cyclic_list: list[object] = []
    cyclic_list.append(cyclic_list)
    stats.record_termux_pkg_result("p7a", "changed", run_id="r2", upgraded_packages=cyclic_list)

    # record_event sanitizes non-finite floats to strings so events are preserved.
    stats.record_event(
        "soft_health",
        "p7a",
        nan_v=float("nan"),
        inf_v=float("inf"),
        ninf_v=float("-inf"),
    )
    events_raw = (tmp_path / "stats" / stats.EVENTS_JSONL).read_text(encoding="utf-8")
    assert "NaN" not in events_raw and "Infinity" not in events_raw
    rows = _read_jsonl(tmp_path / "stats" / stats.EVENTS_JSONL)
    assert len(rows) == 1
    assert rows[0]["nan_v"] == "nan"
    assert rows[0]["inf_v"] == "inf"
    assert rows[0]["ninf_v"] == "-inf"


def test_query_events_skips_non_dict_non_strict_recursion_and_overlong_lines(tmp_path, monkeypatch):
    stats_dir = tmp_path / "stats"
    stats_dir.mkdir()
    events_path = stats_dir / stats.EVENTS_JSONL
    valid = json.dumps({"ts": "2026-06-01T12:00:00Z", "type": "soft_health", "device": "p7a"})
    overlong = json.dumps({"ts": "2026-06-01T12:00:01Z", "pad": "x" * stats.MAX_LINE_BYTES})
    events_path.write_text(
        "\n".join(
            [
                "123",
                "[]",
                '"hello"',
                "null",
                '{"ts":"2026-06-01T12:00:00Z","x":NaN}',
                '{"ts":"2026-06-01T12:00:00Z","x":Infinity}',
                '{"ts":"2026-06-01T12:00:00Z","x":1e999}',
                '{"ts":["bad-ts"],"type":"soft_health","device":"p7a"}',
                overlong,
                valid,
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(stats, "STATS_DIR", stats_dir)

    rows = stats.query_events()
    assert len(rows) == 1
    assert rows[0]["device"] == "p7a"

    # Mocked RecursionError from json.loads must be caught and skipped.
    real_loads = stats.json.loads

    def _boom_on_second(text, *args, **kwargs):
        if "p7a" in text:
            raise RecursionError("too deep")
        return real_loads(text, *args, **kwargs)

    monkeypatch.setattr(stats.json, "loads", _boom_on_second)
    assert stats.query_events() == []


def test_query_events_guards_naive_since_and_until(tmp_path, monkeypatch):
    import datetime

    stats_dir = tmp_path / "stats"
    stats_dir.mkdir()
    (stats_dir / stats.EVENTS_JSONL).write_text(
        '{"ts":"2026-06-01T12:00:00Z","type":"soft_health","device":"p7a"}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(stats, "STATS_DIR", stats_dir)

    naive_since = datetime.datetime(2026, 6, 1, 0, 0, 0)
    naive_until = datetime.datetime(2026, 6, 2, 0, 0, 0)
    assert stats.query_events(since=naive_since) == []
    assert stats.query_events(until=naive_until) == []

    aware_since = datetime.datetime(2026, 6, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    aware_until = datetime.datetime(2026, 6, 2, 0, 0, 0, tzinfo=datetime.timezone.utc)
    assert len(stats.query_events(since=aware_since, until=aware_until)) == 1


def test_aggregate_stats_guards_unhashable_fields(tmp_path, monkeypatch):
    stats_dir = tmp_path / "stats"
    stats_dir.mkdir()
    lines = [
        {"ts": "2026-06-01T12:00:00Z", "type": "connection_path", "device": ["bad"], "via": {"k": "v"}},
        {"ts": "2026-06-01T12:00:01Z", "type": "heal_triggered", "device": "p7a", "heal": ["list"]},
        {"ts": "2026-06-01T12:00:02Z", "type": "device_status", "device": {"d": 1}, "status": ["online"]},
        {"ts": "2026-06-01T12:00:03Z", "type": "issue_detected", "device": "p7a", "issue": {"i": 1}},
        {"ts": "2026-06-01T12:00:04Z", "type": ["bad"], "device": "hd8"},
        {"ts": "2026-06-01T12:00:05Z", "type": "device_status", "device": "p7a", "status": "online"},
    ]
    (stats_dir / stats.EVENTS_JSONL).write_text(
        "\n".join(json.dumps(row) for row in lines) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(stats, "STATS_DIR", stats_dir)

    agg = stats.aggregate_stats()
    assert agg["total_events"] == 6
    assert agg["devices_seen"] == ["", "hd8", "p7a"]
    assert agg["connection_paths"] == {"unknown": 1}
    assert agg["heals"] == {"unknown": 1}
    assert agg["issues"] == {"unknown": 1}
    assert agg["device_status"] == {"": {"online": 0, "offline": 0}, "p7a": {"online": 1, "offline": 0}}
