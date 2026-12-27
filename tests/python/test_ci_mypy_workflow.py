"""The mypy CI workflow stays enforced and matches pre-commit and `just lint`."""

import fnmatch
import re
from collections.abc import Callable, Hashable
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]

_YAML12_BOOL_RE = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")
_REQUIRED_PR_TYPES = frozenset({"opened", "synchronize", "reopened"})


class _WorkflowLoader(yaml.SafeLoader):
    """YAML loader enforcing unique explicit mapping keys and YAML 1.2 bools."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._checked_mapping_nodes: set[int] = set()

    def _reject_duplicate_keys(self, node: yaml.MappingNode) -> None:
        # Check explicit keys before flatten_mapping() expands `<<` merge overrides.
        if id(node) in self._checked_mapping_nodes:
            return
        self._checked_mapping_nodes.add(id(node))
        seen: set[Any] = set()
        seen_merge = False
        for key_node, _value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                if seen_merge:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping",
                        node.start_mark,
                        f"found duplicate key {key_node.value!r}",
                        key_node.start_mark,
                    )
                seen_merge = True
                continue
            key = self.construct_object(key_node, deep=False)
            if not isinstance(key, Hashable):
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found unhashable key",
                    key_node.start_mark,
                )
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            seen.add(key)

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        self._reject_duplicate_keys(node)
        super().flatten_mapping(node)


# Strip YAML 1.1 yes/no/on/off bool resolution without mutating yaml.SafeLoader.
_WorkflowLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:bool"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
for _first in ("t", "T", "f", "F"):
    _WorkflowLoader.yaml_implicit_resolvers.setdefault(_first, []).append(("tag:yaml.org,2002:bool", _YAML12_BOOL_RE))


def _load_workflow_yaml(text: str) -> Any:
    return yaml.load(text, Loader=_WorkflowLoader)


def _workflow() -> dict[Any, Any]:
    return _load_workflow_yaml((REPO / ".github/workflows/mypy.yml").read_text())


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


def _assert_no_run_overrides(node: dict[str, Any], label: str) -> None:
    if "defaults" not in node:
        return
    defaults = node["defaults"]
    assert isinstance(defaults, dict), f"{label}.defaults must be a mapping"
    if "run" not in defaults:
        return
    run_defaults = defaults["run"]
    assert isinstance(run_defaults, dict), f"{label}.defaults.run must be a mapping"
    for key in ("shell", "working-directory"):
        assert key not in run_defaults, f"{label}.defaults.run must not define '{key}'"


def _branch_matches(branch: str, pattern: str) -> bool:
    # Approximates GitHub Actions filter patterns; fnmatchcase treats '+' literally and '*' matches '/'.
    return fnmatch.fnmatchcase(branch, pattern)


def assert_mypy_workflow_enforced(workflow: dict[str, Any]) -> None:
    on = workflow.get("on")
    assert isinstance(on, dict), "workflow must define an 'on' mapping"

    for event in ("push", "pull_request"):
        assert event in on, f"workflow 'on' must include '{event}'"
        trigger = on[event]
        if trigger is None:
            continue
        assert isinstance(trigger, dict), f"on.{event} must be a mapping or null"
        assert "paths" not in trigger, f"on.{event} must not define a 'paths' filter"
        assert "paths-ignore" not in trigger, f"on.{event} must not define a 'paths-ignore' filter"
        if event == "push":
            assert "types" not in trigger, "on.push must not define 'types'"
        elif "types" in trigger:
            pr_types = trigger["types"]
            assert isinstance(pr_types, list) and all(isinstance(item, str) for item in pr_types), (
                "on.pull_request.types must be a list of strings"
            )
            missing = sorted(_REQUIRED_PR_TYPES - set(pr_types))
            assert not missing, f"on.pull_request.types must include {missing}"
        if "branches" in trigger:
            branches = trigger["branches"]
            assert isinstance(branches, list), f"on.{event}.branches must be a list"
            matched = False
            for pattern in branches:
                assert isinstance(pattern, str), f"on.{event}.branches entries must be strings"
                if pattern.startswith("!"):
                    if _branch_matches("master", pattern[1:]):
                        matched = False
                elif _branch_matches("master", pattern):
                    matched = True
            assert matched is True, f"on.{event}.branches must include 'master' after ordered pattern evaluation"
        if "branches-ignore" in trigger:
            ignored = trigger["branches-ignore"]
            assert isinstance(ignored, list), f"on.{event}.branches-ignore must be a list"
            for pattern in ignored:
                assert isinstance(pattern, str), f"on.{event}.branches-ignore entries must be strings"
                assert not _branch_matches("master", pattern), (
                    f"on.{event}.branches-ignore pattern {pattern!r} excludes 'master'"
                )

    _assert_no_run_overrides(workflow, "workflow")

    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict), "workflow must define a 'jobs' mapping"
    job = jobs.get("mypy")
    assert isinstance(job, dict), "workflow must define a 'jobs.mypy' mapping"
    assert "if" not in job, "jobs.mypy must not define an 'if' condition"
    assert "needs" not in job, "jobs.mypy must not define 'needs'"
    assert "strategy" not in job, "jobs.mypy must not define 'strategy'"
    _assert_no_continue_on_error(job, "jobs.mypy")
    _assert_no_run_overrides(job, "jobs.mypy")

    steps = job.get("steps")
    assert isinstance(steps, list) and steps, "jobs.mypy must define non-empty 'steps'"
    for index, step in enumerate(steps):
        assert isinstance(step, dict), f"jobs.mypy.steps[{index}] must be a mapping"
        assert "if" not in step, f"jobs.mypy.steps[{index}] must not define an 'if' condition"
        _assert_no_continue_on_error(step, f"jobs.mypy.steps[{index}]")

    mypy_steps = [step for step in steps if isinstance(step.get("run"), str) and "mypy" in step["run"]]
    assert len(mypy_steps) == 1, "jobs.mypy must contain exactly one mypy run step"
    for key in ("shell", "working-directory"):
        assert key not in mypy_steps[0], f"the mypy run step must not define '{key}'"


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


@pytest.mark.parametrize("branches", [["!other", "master"], ["!master", "master"]])
def test_ordered_branches_reinclude_master_passes(branches: list[str]) -> None:
    workflow = _base_workflow()
    workflow["on"]["push"] = {"branches": branches}
    workflow["on"]["pull_request"] = {"branches": branches}
    assert_mypy_workflow_enforced(workflow)


def test_pull_request_types_with_defaults_passes() -> None:
    workflow = _base_workflow()
    workflow["on"]["pull_request"]["types"] = ["opened", "synchronize", "reopened", "ready_for_review"]
    assert_mypy_workflow_enforced(workflow)


def test_workflow_loader_keeps_on_string_and_allows_merge_override() -> None:
    parsed = _load_workflow_yaml(
        """
defaults_step: &base_step
  name: original
  run: uvx mypy@latest tests/
on:
  push:
    branches: ["master"]
  pull_request:
    branches: ["master"]
jobs:
  mypy:
    steps:
      - uses: actions/checkout@deadbeef
      - <<: *base_step
        name: overridden
"""
    )
    assert "on" in parsed
    assert True not in parsed
    assert_mypy_workflow_enforced(parsed)


def test_workflow_loader_rejects_duplicate_keys() -> None:
    text = """
on:
  push:
  pull_request:
jobs:
  mypy:
    steps:
      - uses: actions/checkout@deadbeef
      - name: mypy
        run: uvx mypy@latest tests/
        continue-on-error: true
        continue-on-error: false
"""
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key 'continue-on-error'"):
        _load_workflow_yaml(text)


def test_workflow_loader_rejects_duplicate_keys_in_merge_target() -> None:
    text = """
on:
  push:
  pull_request:
jobs:
  mypy:
    steps:
      - uses: actions/checkout@deadbeef
      - <<: &dup
          continue-on-error: true
          continue-on-error: false
        name: mypy
        run: uvx mypy@latest tests/
"""
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key 'continue-on-error'"):
        _load_workflow_yaml(text)


def test_workflow_loader_merge_continue_on_error_still_rejected() -> None:
    text = """
on:
  push:
  pull_request:
jobs:
  mypy:
    steps:
      - uses: actions/checkout@deadbeef
      - <<: &bypass
          continue-on-error: true
        name: mypy
        run: uvx mypy@latest tests/
"""
    with pytest.raises(AssertionError, match=r"jobs\.mypy\.steps\[1\] must not set continue-on-error"):
        assert_mypy_workflow_enforced(_load_workflow_yaml(text))


@pytest.mark.parametrize("value", ["no", "off", "NO", "OFF", "yes", "on"])
def test_workflow_loader_treats_yaml11_bool_words_as_strings(value: str) -> None:
    text = f"""
on:
  push:
  pull_request:
jobs:
  mypy:
    steps:
      - uses: actions/checkout@deadbeef
      - name: mypy
        run: uvx mypy@latest tests/
        continue-on-error: {value}
"""
    workflow = _load_workflow_yaml(text)
    assert workflow["jobs"]["mypy"]["steps"][1]["continue-on-error"] == value
    with pytest.raises(AssertionError, match=r"jobs\.mypy\.steps\[1\] must not set continue-on-error"):
        assert_mypy_workflow_enforced(workflow)


def test_boolean_true_key_does_not_satisfy_on_mapping() -> None:
    text = """
true:
  push:
  pull_request:
jobs:
  mypy:
    steps:
      - uses: actions/checkout@deadbeef
      - name: mypy
        run: uvx mypy@latest tests/
"""
    workflow = _load_workflow_yaml(text)
    assert True in workflow
    assert "on" not in workflow
    with pytest.raises(AssertionError, match=r"'on' mapping"):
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
            "push branches negated master",
            lambda w: w["on"]["push"].__setitem__("branches", ["master", "!master"]),
            r"on\.push\.branches must include 'master'",
        ),
        (
            "push branches negated star",
            lambda w: w["on"]["push"].__setitem__("branches", ["master", "!*"]),
            r"on\.push\.branches must include 'master'",
        ),
        (
            "push branches negated globstar",
            lambda w: w["on"]["push"].__setitem__("branches", ["master", "!**"]),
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
            "pull_request branches negated master",
            lambda w: w["on"]["pull_request"].__setitem__("branches", ["master", "!master"]),
            r"on\.pull_request\.branches must include 'master'",
        ),
        (
            "pull_request branches negated star",
            lambda w: w["on"]["pull_request"].__setitem__("branches", ["master", "!*"]),
            r"on\.pull_request\.branches must include 'master'",
        ),
        (
            "pull_request branches negated globstar",
            lambda w: w["on"]["pull_request"].__setitem__("branches", ["master", "!**"]),
            r"on\.pull_request\.branches must include 'master'",
        ),
        (
            "push types defined",
            lambda w: w["on"]["push"].__setitem__("types", ["created"]),
            r"on\.push must not define 'types'",
        ),
        (
            "pull_request types closed",
            lambda w: w["on"]["pull_request"].__setitem__("types", ["closed"]),
            r"on\.pull_request\.types must include",
        ),
        (
            "pull_request types labeled",
            lambda w: w["on"]["pull_request"].__setitem__("types", ["labeled"]),
            r"on\.pull_request\.types must include",
        ),
        (
            "pull_request types empty",
            lambda w: w["on"]["pull_request"].__setitem__("types", []),
            r"on\.pull_request\.types must include",
        ),
        (
            "pull_request types missing reopened",
            lambda w: w["on"]["pull_request"].__setitem__("types", ["opened", "synchronize"]),
            r"on\.pull_request\.types must include \['reopened'\]",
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
            "workflow defaults run shell",
            lambda w: w.__setitem__("defaults", {"run": {"shell": "bash -c 'true' -- {0}"}}),
            r"workflow\.defaults\.run must not define 'shell'",
        ),
        (
            "workflow defaults run working-directory",
            lambda w: w.__setitem__("defaults", {"run": {"working-directory": "docs"}}),
            r"workflow\.defaults\.run must not define 'working-directory'",
        ),
        (
            "job defaults run shell",
            lambda w: w["jobs"]["mypy"].__setitem__("defaults", {"run": {"shell": "bash -c 'true' -- {0}"}}),
            r"jobs\.mypy\.defaults\.run must not define 'shell'",
        ),
        (
            "job defaults run working-directory",
            lambda w: w["jobs"]["mypy"].__setitem__("defaults", {"run": {"working-directory": "docs"}}),
            r"jobs\.mypy\.defaults\.run must not define 'working-directory'",
        ),
        (
            "job if condition",
            lambda w: w["jobs"]["mypy"].__setitem__("if", False),
            r"jobs\.mypy must not define an 'if'",
        ),
        (
            "job needs",
            lambda w: w["jobs"]["mypy"].__setitem__("needs", ["failing_gate"]),
            r"jobs\.mypy must not define 'needs'",
        ),
        (
            "job strategy matrix empty",
            lambda w: w["jobs"]["mypy"].__setitem__("strategy", {"matrix": {"python": []}}),
            r"jobs\.mypy must not define 'strategy'",
        ),
        (
            "checkout step if condition",
            lambda w: w["jobs"]["mypy"]["steps"][0].__setitem__("if", False),
            r"jobs\.mypy\.steps\[0\] must not define an 'if' condition",
        ),
        (
            "mypy step if condition",
            lambda w: w["jobs"]["mypy"]["steps"][1].__setitem__("if", False),
            r"jobs\.mypy\.steps\[1\] must not define an 'if' condition",
        ),
        (
            "mypy step shell override",
            lambda w: w["jobs"]["mypy"]["steps"][1].__setitem__("shell", "bash -c 'true' -- {0}"),
            r"mypy run step must not define 'shell'",
        ),
        (
            "mypy step working-directory override",
            lambda w: w["jobs"]["mypy"]["steps"][1].__setitem__("working-directory", "docs"),
            r"mypy run step must not define 'working-directory'",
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
