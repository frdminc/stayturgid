"""Tests for tests/check_healing_coverage.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from tests import check_healing_coverage as chc

SCRIPT_PATH = chc.REPO / "tests" / "check_healing_coverage.py"


def _write_registry(tmp_path: Path, mechanisms: dict[str, Any], desired_states: dict[str, Any]) -> Path:
    reg_path = tmp_path / "healing_registry.json"
    reg_path.write_text(
        json.dumps({"_schema": 1, "mechanisms": mechanisms, "desired_states": desired_states}),
        encoding="utf-8",
    )
    return reg_path


def _write_file(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_live_repo_passes() -> None:
    r = chc.run_check()
    assert r.registry_loaded is True
    assert r.errors == 0
    assert r.missing_files == []


def test_dead_literal_alongside_valid_file_fails(tmp_path: Path) -> None:
    _write_file(tmp_path, "src/valid.py", "# @heals: STATE-ONE\n")
    reg_path = _write_registry(
        tmp_path,
        mechanisms={"alpha": {"files": ["src/valid.py", "src/missing.py"]}},
        desired_states={"STATE-ONE": {"must_cover": ["alpha"], "should_cover": []}},
    )

    r = chc.run_check(registry_path=reg_path, repo_root=tmp_path)
    assert r.registry_loaded is True
    assert r.missing_files == [("alpha", "src/missing.py")]
    assert r.errors > 0
    assert r.mech_counts == {"alpha": 1}
    assert r.missing_must == []


def test_dead_glob_and_whitespace_patterns_fail(tmp_path: Path) -> None:
    _write_file(tmp_path, "src/valid.py", "# @heals: STATE-ONE\n")
    (tmp_path / "only_dirs" / "sub.py").mkdir(parents=True)
    reg_path = _write_registry(
        tmp_path,
        mechanisms={
            "alpha": {
                "files": [
                    "src/valid.py",
                    "nonexistent/*.py",
                    "only_dirs/*.py",
                    "   ",
                    "",
                ]
            }
        },
        desired_states={"STATE-ONE": {"must_cover": ["alpha"], "should_cover": []}},
    )

    r = chc.run_check(registry_path=reg_path, repo_root=tmp_path)
    assert r.registry_loaded is True
    assert r.missing_files == [
        ("alpha", "nonexistent/*.py"),
        ("alpha", "only_dirs/*.py"),
        ("alpha", "   "),
        ("alpha", ""),
    ]
    assert r.errors > 0


def test_valid_glob_matching_regular_file_passes(tmp_path: Path) -> None:
    _write_file(tmp_path, "src/handler.py", "# @heals: STATE-ONE\n")
    (tmp_path / "src" / "subdir.py").mkdir(parents=True)
    reg_path = _write_registry(
        tmp_path,
        mechanisms={"alpha": {"files": ["src/*.py"]}},
        desired_states={"STATE-ONE": {"must_cover": ["alpha"], "should_cover": []}},
    )

    r = chc.run_check(registry_path=reg_path, repo_root=tmp_path)
    assert r.registry_loaded is True
    assert r.missing_files == []
    assert r.errors == 0
    assert r.mech_counts == {"alpha": 1}


def test_resolve_files_backwards_compatible() -> None:
    paths = chc.resolve_files(["tests/healing_registry.json", "does/not/exist.py"])
    assert paths == [chc.REPO / "tests" / "healing_registry.json"]


def test_cli_live_repo_tap_and_summary() -> None:
    tap = subprocess.run(
        [sys.executable, str(SCRIPT_PATH)],
        cwd=chc.REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert tap.returncode == 0, tap.stdout + tap.stderr
    assert "not ok" not in tap.stdout

    summary = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--summary"],
        cwd=chc.REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert summary.returncode == 0, summary.stdout + summary.stderr
    assert summary.stdout.startswith("PASS: healing coverage")


def test_cli_dead_file_fixture_tap_and_summary(tmp_path: Path, monkeypatch, capsys) -> None:
    _write_file(tmp_path, "src/valid.py", "# @heals: STATE-ONE\n")
    reg_path = _write_registry(
        tmp_path,
        mechanisms={"alpha": {"files": ["src/valid.py", "src/gone.py"]}},
        desired_states={"STATE-ONE": {"must_cover": ["alpha"], "should_cover": []}},
    )

    monkeypatch.setattr(chc, "REGISTRY_PATH", reg_path)
    monkeypatch.setattr(chc, "REPO", tmp_path)

    monkeypatch.setattr(sys, "argv", ["check_healing_coverage.py"])
    assert chc.main() == 1
    tap_out = capsys.readouterr().out
    assert "not ok" in tap_out
    assert "alpha" in tap_out
    assert "src/gone.py" in tap_out

    monkeypatch.setattr(sys, "argv", ["check_healing_coverage.py", "--summary"])
    assert chc.main() == 1
    summary_out = capsys.readouterr().out
    assert summary_out.startswith("FAIL: healing coverage")
    assert "1 missing mechanism file(s)" in summary_out
