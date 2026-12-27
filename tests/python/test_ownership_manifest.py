"""Checks for the core-versus-site ownership manifest (issue #50, ADR 007).

The schema checks and unmatched-glob check always fail. The checks that verify
every in-scope tracked file belongs to exactly one concern only warn by
default, so adding a playbook or script does not break `just test` before the
operator has adopted the manifest. Set STAYTURGID_OWNERSHIP_STRICT=1 to make
those classification checks fail instead.
"""

import os
import subprocess
import warnings
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "docs/architecture/ownership-manifest.yml"
DISPOSITIONS = {
    "core",
    "site",
    "private",
    "shared-contract",
    "retire",
    "core+site-data",
    "split",
    "decision-needed",
}
DECISIONS = {f"D{i}" for i in range(1, 8)}
SCOPE_DIRS = ("ansible/", "ansible_collections/", "control/", "device/", "examples/", "just/")
SCOPE_FILES = {"justfile"}
STRICT = os.environ.get("STAYTURGID_OWNERSHIP_STRICT") == "1"


def _manifest():
    return yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))


_SCRUBBED_GIT_ENV_VARS = ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_PREFIX", "GIT_COMMON_DIR")


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _SCRUBBED_GIT_ENV_VARS}


def _git_ls(*pathspec: str, root: Path = ROOT) -> set[str]:
    env = _clean_git_env() if root != ROOT else None
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--", *pathspec],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    ).stdout
    return {line for line in out.splitlines() if line}


def _unmatched_globs(concerns: list[dict[str, Any]], root: Path = ROOT) -> list[str]:
    return [
        f"{entry['concern']}:{glob}"
        for entry in concerns
        for glob in entry["paths"]
        if not glob.strip() or not _git_ls(f":(glob){glob}", root=root)
    ]


def _check_globs_match_tracked_files(concerns: list[dict[str, Any]], root: Path = ROOT) -> None:
    empty = _unmatched_globs(concerns, root=root)
    extra = f" (+{len(empty) - 40} more)" if len(empty) > 40 else ""
    assert not empty, "ownership manifest: globs that match no tracked file: " + ", ".join(sorted(empty)[:40]) + extra


def _report(problems, what):
    if not problems:
        return
    message = f"ownership manifest: {what}: " + ", ".join(sorted(problems)[:40])
    if STRICT:
        pytest.fail(message)
    warnings.warn(message, stacklevel=2)


def test_manifest_schema():
    concerns = _manifest()
    assert isinstance(concerns, list) and concerns
    seen = set()
    for entry in concerns:
        assert {"concern", "title", "paths", "disposition"} <= entry.keys(), entry
        assert entry["concern"] not in seen, entry["concern"]
        seen.add(entry["concern"])
        assert entry["disposition"] in DISPOSITIONS, entry["concern"]
        assert entry.get("decision", "D1") in DECISIONS, entry["concern"]
        if entry["disposition"] == "decision-needed":
            assert "decision" in entry, entry["concern"]
        assert entry["paths"] and all(isinstance(p, str) and p.strip() for p in entry["paths"]), entry["concern"]


def test_every_glob_matches_a_tracked_file():
    if not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    _check_globs_match_tracked_files(_manifest())


def test_dead_glob_fails_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(f"{__name__}.STRICT", False)
    env = _clean_git_env()
    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True, env=env)
    (tmp_path / "keep.txt").write_text("ok\n", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "ok.txt").write_text("ok\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", "keep.txt", "sub/ok.txt"],
        check=True,
        capture_output=True,
        env=env,
    )

    _check_globs_match_tracked_files([{"concern": "sample", "paths": ["keep.txt", "sub/**"]}], root=tmp_path)
    with pytest.raises(AssertionError, match=r"sample:missing/\*\*"):
        _check_globs_match_tracked_files(
            [{"concern": "sample", "paths": ["keep.txt", "sub/**", "missing/**"]}],
            root=tmp_path,
        )
    with pytest.raises(AssertionError, match=r"sample:   "):
        _check_globs_match_tracked_files([{"concern": "sample", "paths": ["keep.txt", "   "]}], root=tmp_path)
    many_missing = [f"missing/{i}" for i in range(41)]
    with pytest.raises(AssertionError, match=r"sample:missing/8 \(\+1 more\)(?:\n|$)"):
        _check_globs_match_tracked_files([{"concern": "sample", "paths": many_missing}], root=tmp_path)


def test_in_scope_files_belong_to_exactly_one_concern():
    if not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    owners = defaultdict(set)
    for entry in _manifest():
        for path in _git_ls(*(f":(glob){glob}" for glob in entry["paths"])):
            owners[path].add(entry["concern"])
    in_scope = {path for path in _git_ls() if path.startswith(SCOPE_DIRS) or path in SCOPE_FILES}
    _report({p for p in in_scope if p not in owners}, "unclassified tracked files")
    _report({f"{p} ({'/'.join(sorted(c))})" for p, c in owners.items() if len(c) > 1}, "files in two concerns")
