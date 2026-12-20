"""The mypy CI workflow stays enforced and matches pre-commit and `just lint`."""

import fnmatch
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]


def _workflow() -> dict[Any, Any]:
    return yaml.safe_load((REPO / ".github/workflows/mypy.yml").read_text())


def _workflow_paths() -> list[str]:
    runs = [step.get("run", "") for step in _workflow()["jobs"]["mypy"]["steps"]]
    (command,) = [run.split() for run in runs if "mypy" in run]
    assert command[:2] == ["uvx", "mypy@latest"]
    return command[2:]


def _assert_no_continue_on_error(node: dict[str, Any], label: str) -> None:
    if "continue-on-error" in node:
        assert node["continue-on-error"] is False, (
            f"{label} must not set continue-on-error to {node['continue-on-error']!r}"
        )


def assert_mypy_workflow_enforced(workflow: dict[str, Any]) -> None:
    raw_workflow: dict[Any, Any] = workflow
    # PyYAML 1.1 parses an unquoted `on:` key as boolean True.
    on = raw_workflow["on"] if "on" in raw_workflow else raw_workflow.get(True)
    assert isinstance(on, dict), "workflow must define an 'on' mapping"

    for event in ("push", "pull_request"):
        assert event in on, f"workflow 'on' must include '{event}'"
        trigger = on[event]
        if trigger is None:
            continue
        assert isinstance(trigger, dict), f"on.{event} must be a mapping or null"
        assert "paths" not in trigger, f"on.{event} must not define a 'paths' filter"
        assert "paths-ignore" not in trigger, f"on.{event} must not define a 'paths-ignore' filter"
        if "branches" in trigger:
            branches = trigger["branches"]
            assert isinstance(branches, list) and "master" in branches, f"on.{event}.branches must include 'master'"
        if "branches-ignore" in trigger:
            ignored = trigger["branches-ignore"]
            assert isinstance(ignored, list), f"on.{event}.branches-ignore must be a list"
            for pattern in ignored:
                assert isinstance(pattern, str), f"on.{event}.branches-ignore entries must be strings"
                assert not fnmatch.fnmatchcase("master", pattern), (
                    f"on.{event}.branches-ignore pattern {pattern!r} excludes 'master'"
                )

    jobs = raw_workflow.get("jobs")
    assert isinstance(jobs, dict), "workflow must define a 'jobs' mapping"
    job = jobs.get("mypy")
    assert isinstance(job, dict), "workflow must define a 'jobs.mypy' mapping"
    assert "if" not in job, "jobs.mypy must not define an 'if' condition"
    _assert_no_continue_on_error(job, "jobs.mypy")

    steps = job.get("steps")
    assert isinstance(steps, list) and steps, "jobs.mypy must define non-empty 'steps'"
    for index, step in enumerate(steps):
        assert isinstance(step, dict), f"jobs.mypy.steps[{index}] must be a mapping"
        _assert_no_continue_on_error(step, f"jobs.mypy.steps[{index}]")

    mypy_steps = [step for step in steps if isinstance(step.get("run"), str) and "mypy" in step["run"]]
    assert len(mypy_steps) == 1, "jobs.mypy must contain exactly one mypy run step"
    assert "if" not in mypy_steps[0], "the mypy run step must not define an 'if' condition"


def _base_workflow() -> dict[str, Any]:
    return {
        "on": {
            "push": {"branches": ["master"]},
            "pull_request": {"branches": ["master"]},
        },
        "permissions": {"contents": "read"},
        "jobs": {
            "mypy": {
                "steps": [
                    {"uses": "actions/checkout@deadbeef"},
                    {"name": "mypy", "run": "uvx mypy@latest tests/"},
                ]
            }
        },
    }


def test_paths_match_pre_commit_hook() -> None:
    config = yaml.safe_load((REPO / ".pre-commit-config.yaml").read_text())
    (hook,) = [h for repo in config["repos"] for h in repo["hooks"] if h["id"] == "mypy"]
    assert _workflow_paths() == hook["args"]


def test_paths_match_just_lint() -> None:
    text = (REPO / "just/tests.just").read_text()
    (args,) = re.findall(r"^\s*mypy (.+?) \|\| rc=1$", text, re.MULTILINE)
    assert _workflow_paths() == args.split()


def test_workflow_token_is_read_only() -> None:
    workflow = _workflow()
    assert workflow["permissions"] == {"contents": "read"}
    assert "permissions" not in workflow["jobs"]["mypy"]


def test_workflow_is_enforced() -> None:
    assert_mypy_workflow_enforced(_workflow())


def test_unrestricted_triggers_pass() -> None:
    workflow = _base_workflow()
    workflow["on"]["push"] = None
    workflow["on"]["pull_request"] = {}
    assert_mypy_workflow_enforced(workflow)


def test_literal_false_continue_on_error_passes() -> None:
    workflow = _base_workflow()
    workflow["jobs"]["mypy"]["continue-on-error"] = False
    for step in workflow["jobs"]["mypy"]["steps"]:
        step["continue-on-error"] = False
    assert_mypy_workflow_enforced(workflow)


def test_non_master_branches_ignore_passes() -> None:
    workflow = _base_workflow()
    workflow["on"]["push"] = {"branches-ignore": ["release/*"]}
    workflow["on"]["pull_request"] = {"branches-ignore": ["dependabot/**"]}
    assert_mypy_workflow_enforced(workflow)


@pytest.mark.parametrize(
    ("label", "mutate", "match"),
    [
        (
            "job continue-on-error true",
            lambda w: w["jobs"]["mypy"].__setitem__("continue-on-error", True),
            r"jobs\.mypy must not set continue-on-error",
        ),
        (
            "job continue-on-error expr true",
            lambda w: w["jobs"]["mypy"].__setitem__("continue-on-error", "${{ true }}"),
            r"jobs\.mypy must not set continue-on-error",
        ),
        (
            "job continue-on-error expr false",
            lambda w: w["jobs"]["mypy"].__setitem__("continue-on-error", "${{ false }}"),
            r"jobs\.mypy must not set continue-on-error",
        ),
        (
            "job continue-on-error int 0",
            lambda w: w["jobs"]["mypy"].__setitem__("continue-on-error", 0),
            r"jobs\.mypy must not set continue-on-error",
        ),
        (
            "checkout step continue-on-error true",
            lambda w: w["jobs"]["mypy"]["steps"][0].__setitem__("continue-on-error", True),
            r"jobs\.mypy\.steps\[0\] must not set continue-on-error",
        ),
        (
            "mypy step continue-on-error true",
            lambda w: w["jobs"]["mypy"]["steps"][1].__setitem__("continue-on-error", True),
            r"jobs\.mypy\.steps\[1\] must not set continue-on-error",
        ),
        (
            "mypy step continue-on-error expr",
            lambda w: w["jobs"]["mypy"]["steps"][1].__setitem__("continue-on-error", "${{ true }}"),
            r"jobs\.mypy\.steps\[1\] must not set continue-on-error",
        ),
        ("on missing", lambda w: w.pop("on"), r"'on' mapping"),
        ("on null", lambda w: w.__setitem__("on", None), r"'on' mapping"),
        ("on list", lambda w: w.__setitem__("on", ["push", "pull_request"]), r"'on' mapping"),
        ("push removed", lambda w: w["on"].pop("push"), r"must include 'push'"),
        ("pull_request removed", lambda w: w["on"].pop("pull_request"), r"must include 'pull_request'"),
        ("push non-mapping", lambda w: w["on"].__setitem__("push", "master"), r"on\.push must be a mapping or null"),
        (
            "push master removed",
            lambda w: w["on"]["push"].__setitem__("branches", ["dev"]),
            r"on\.push\.branches must include 'master'",
        ),
        (
            "push empty branches",
            lambda w: w["on"]["push"].__setitem__("branches", []),
            r"on\.push\.branches must include 'master'",
        ),
        (
            "pull_request master removed",
            lambda w: w["on"]["pull_request"].__setitem__("branches", ["dev"]),
            r"on\.pull_request\.branches must include 'master'",
        ),
        (
            "pull_request empty branches",
            lambda w: w["on"]["pull_request"].__setitem__("branches", []),
            r"on\.pull_request\.branches must include 'master'",
        ),
        (
            "push branches-ignore master",
            lambda w: w["on"].__setitem__("push", {"branches-ignore": ["master"]}),
            r"on\.push\.branches-ignore .* excludes 'master'",
        ),
        (
            "push branches-ignore star",
            lambda w: w["on"].__setitem__("push", {"branches-ignore": ["*"]}),
            r"on\.push\.branches-ignore .* excludes 'master'",
        ),
        (
            "push branches-ignore globstar",
            lambda w: w["on"].__setitem__("push", {"branches-ignore": ["**"]}),
            r"on\.push\.branches-ignore .* excludes 'master'",
        ),
        (
            "pull_request branches-ignore master",
            lambda w: w["on"].__setitem__("pull_request", {"branches-ignore": ["master"]}),
            r"on\.pull_request\.branches-ignore .* excludes 'master'",
        ),
        (
            "pull_request branches-ignore star",
            lambda w: w["on"].__setitem__("pull_request", {"branches-ignore": ["*"]}),
            r"on\.pull_request\.branches-ignore .* excludes 'master'",
        ),
        (
            "pull_request branches-ignore globstar",
            lambda w: w["on"].__setitem__("pull_request", {"branches-ignore": ["**"]}),
            r"on\.pull_request\.branches-ignore .* excludes 'master'",
        ),
        (
            "push branches-ignore null",
            lambda w: w["on"].__setitem__("push", {"branches-ignore": None}),
            r"on\.push\.branches-ignore must be a list",
        ),
        (
            "push paths filter",
            lambda w: w["on"]["push"].__setitem__("paths", ["**/*.py"]),
            r"on\.push must not define a 'paths' filter",
        ),
        (
            "push paths-ignore filter",
            lambda w: w["on"]["push"].__setitem__("paths-ignore", ["docs/**"]),
            r"on\.push must not define a 'paths-ignore' filter",
        ),
        (
            "pull_request paths filter",
            lambda w: w["on"]["pull_request"].__setitem__("paths", ["**/*.py"]),
            r"on\.pull_request must not define a 'paths' filter",
        ),
        (
            "pull_request paths-ignore filter",
            lambda w: w["on"]["pull_request"].__setitem__("paths-ignore", ["docs/**"]),
            r"on\.pull_request must not define a 'paths-ignore' filter",
        ),
        (
            "job if condition",
            lambda w: w["jobs"]["mypy"].__setitem__("if", False),
            r"jobs\.mypy must not define an 'if'",
        ),
        (
            "mypy step if condition",
            lambda w: w["jobs"]["mypy"]["steps"][1].__setitem__("if", False),
            r"mypy run step must not define an 'if'",
        ),
        (
            "mypy step missing",
            lambda w: w["jobs"]["mypy"]["steps"].pop(),
            r"exactly one mypy run step",
        ),
    ],
)
def test_workflow_bypass_rejected(label: str, mutate: Callable[[dict[str, Any]], None], match: str) -> None:
    workflow = _base_workflow()
    mutate(workflow)
    with pytest.raises(AssertionError, match=match):
        assert_mypy_workflow_enforced(workflow)
