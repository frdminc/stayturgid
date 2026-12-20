"""Every ``adb ... shell`` ``ansible.builtin.command`` task must set ``expand_argument_vars: false``.

Since ansible-core 2.16, ``ansible.builtin.command`` defaults to ``expand_argument_vars: true`` and
expands ``$VAR`` on the executing host (the control node for ``delegate_to: localhost`` tasks) via
``os.path.expandvars`` before spawning ``adb``. A device-side script such as ``case "$r" in ...``
in ``install_apk.yml`` then has controller environment variables substituted into it before Android
ever sees it. Setting ``expand_argument_vars: false`` inside the module mapping keeps device shell
arguments literal. See ``test_collection_modules_plain_run.py`` for the companion Python-module
guard (``plain_run_command``).
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SCAN_ROOTS = (REPO / "ansible", REPO / "ansible_collections")
COMMAND_MODULES = ("ansible.builtin.command", "ansible.legacy.command", "command")
TASK_SECTIONS = ("pre_tasks", "tasks", "post_tasks", "handlers", "block", "rescue", "always")

# adb global options that consume the following argument before the subcommand.
ADB_OPTIONS_WITH_ARG = frozenset({"-s", "-t", "-H", "-P", "-L", "--one-device"})
_JINJA_EXPR_RE = re.compile(r"\{\{.*?\}\}", re.DOTALL)
_TEMPLATED_ADB_RE = re.compile(r"(?:^|[^A-Za-z0-9])adb(?:_(?:bin|path|exe|cmd))?(?:$|[^A-Za-z0-9])")


@dataclass(frozen=True)
class CommandFinding:
    path: str
    task_name: str
    location: str
    module: str
    command_preview: str
    expand_argument_vars: Any


def _tokenize_command_string(text: str) -> list[str]:
    """Split a command string without breaking spaces or quotes inside ``{{ ... }}`` expressions."""
    placeholders: dict[str, str] = {}

    def _stash(match: re.Match[str]) -> str:
        token = f"__JINJA_{len(placeholders)}__"
        placeholders[token] = match.group(0)
        return token

    stashed = _JINJA_EXPR_RE.sub(_stash, text)
    try:
        raw_tokens = shlex.split(stashed)
    except ValueError:
        raw_tokens = stashed.split()
    return [placeholders.get(tok, tok) for tok in raw_tokens]


def _command_tokens(spec: Any) -> list[str] | None:
    if isinstance(spec, str):
        return _tokenize_command_string(spec)
    if isinstance(spec, dict):
        argv = spec.get("argv")
        if isinstance(argv, list):
            return [str(part) for part in argv]
        cmd = spec.get("cmd")
        if isinstance(cmd, str):
            return _tokenize_command_string(cmd)
    return None


def _is_adb_executable(token: str) -> bool:
    if _JINJA_EXPR_RE.fullmatch(token):
        return bool(_TEMPLATED_ADB_RE.search(token))
    return Path(token).name == "adb"


def _is_adb_shell_command(tokens: list[str]) -> bool:
    if not tokens or not _is_adb_executable(tokens[0]):
        return False
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ADB_OPTIONS_WITH_ARG:
            idx += 2
            continue
        if tok.startswith(("-s", "-t", "-H", "-P", "-L")) and len(tok) > 2:
            idx += 1
            continue
        if tok.startswith("--one-device="):
            idx += 1
            continue
        if tok.startswith("-") and tok != "-":
            idx += 1
            continue
        return tok == "shell"
    return False


def _preview(spec: Any) -> str:
    if isinstance(spec, str):
        return " ".join(spec.split())
    if isinstance(spec, dict):
        if isinstance(spec.get("argv"), list):
            return " ".join(str(part) for part in spec["argv"])
        if isinstance(spec.get("cmd"), str):
            return " ".join(spec["cmd"].split())
    return repr(spec)


def iter_adb_shell_command_tasks(node: Any, path: str, location: str = "") -> Iterator[CommandFinding]:
    """Recursively yield every command task (builtin, legacy, or bare) invoking ``adb ... shell``."""
    if isinstance(node, list):
        for idx, item in enumerate(node):
            yield from iter_adb_shell_command_tasks(item, path, f"{location}[{idx}]")
        return
    if not isinstance(node, dict):
        return

    for section in TASK_SECTIONS:
        children = node.get(section)
        if isinstance(children, list):
            child_loc = f"{location}.{section}" if location else section
            yield from iter_adb_shell_command_tasks(children, path, child_loc)

    for module in COMMAND_MODULES:
        if module not in node:
            continue
        spec = node[module]
        tokens = _command_tokens(spec)
        if tokens is None or not _is_adb_shell_command(tokens):
            continue
        expand_val = spec.get("expand_argument_vars") if isinstance(spec, dict) else None
        yield CommandFinding(
            path=path,
            task_name=str(node.get("name", "<unnamed>")),
            location=location or "<root>",
            module=module,
            command_preview=_preview(spec),
            expand_argument_vars=expand_val,
        )


def find_adb_shell_violations(node: Any, path: str) -> list[CommandFinding]:
    return [f for f in iter_adb_shell_command_tasks(node, path) if f.expand_argument_vars is not False]


def _yaml_files() -> list[Path]:
    return sorted(
        path for root in SCAN_ROOTS for path in root.rglob("*") if path.is_file() and path.suffix in (".yml", ".yaml")
    )


def _scan_repo() -> list[CommandFinding]:
    findings: list[CommandFinding] = []
    for path in _yaml_files():
        rel = str(path.relative_to(REPO))
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if data is not None:
            findings.extend(iter_adb_shell_command_tasks(data, rel))
    return findings


def test_repo_scan_finds_expected_adb_shell_files():
    findings = _scan_repo()
    paths = {f.path for f in findings}
    expected = {
        "ansible/playbooks/fleet/preflight.yml",
        "ansible_collections/stayturgid/android_common/roles/bootstrap_apks/tasks/install_apk.yml",
        "ansible_collections/stayturgid/android_common/roles/bootstrap_apks/tasks/native_agent.yml",
        "ansible_collections/stayturgid/android_common/roles/device_quirks/tasks/main.yml",
        "ansible_collections/stayturgid/firerpa/roles/firerpa/tasks/install.yml",
        "ansible_collections/stayturgid/fleet/roles/post_ui/tasks/main.yml",
    }
    assert expected <= paths
    assert len(findings) >= 16


def test_every_adb_shell_command_task_disables_expand_argument_vars():
    violations = [f for f in _scan_repo() if f.expand_argument_vars is not False]
    assert violations == [], "adb shell command tasks must set expand_argument_vars: false:\n" + "\n".join(
        f"- {v.path} ({v.location}) {v.task_name!r}: "
        f"expand_argument_vars={v.expand_argument_vars!r} | cmd={v.command_preview}"
        for v in violations
    )


@pytest.mark.parametrize(
    ("name", "yaml_text"),
    [
        (
            "missing_expand_argument_vars",
            """
            - name: Launch via monkey
              ansible.builtin.command:
                argv: [adb, -s, "{{ dev }}", shell, 'echo "$HOME"']
            """,
        ),
        (
            "expand_argument_vars_true",
            """
            - name: Explicit true
              ansible.builtin.command:
                argv: [adb, -s, "{{ dev }}", shell, 'echo "$HOME"']
                expand_argument_vars: true
            """,
        ),
        (
            "expand_argument_vars_string_false",
            """
            - name: String false is not boolean False
              ansible.builtin.command:
                argv: [adb, -s, "{{ dev }}", shell, 'echo "$HOME"']
                expand_argument_vars: "false"
            """,
        ),
        (
            "task_level_keyword_not_module_param",
            """
            - name: Wrong placement
              ansible.builtin.command:
                argv: [adb, -s, "{{ dev }}", shell, 'echo "$HOME"']
              expand_argument_vars: false
            """,
        ),
        (
            "nested_block_rescue_always",
            """
            - name: Outer play
              hosts: all
              tasks:
                - block:
                    - rescue:
                        - always:
                            - name: Deep adb shell
                              ansible.builtin.command:
                                argv: [adb, shell, id]
            """,
        ),
        (
            "cmd_string_form",
            """
            - name: Cmd form
              ansible.builtin.command:
                cmd: adb -s {{ dev }} shell echo ok
            """,
        ),
        (
            "free_form_string_with_jinja_lookup_spaces",
            """
            - name: Free form
              ansible.builtin.command: "adb -s {{ lookup('stayturgid.android_common.adb_device', inventory_hostname) }} shell echo ok"
            """,
        ),
        (
            "bare_command_module",
            """
            - name: Bare command
              command: adb -s dev shell echo hi
            """,
        ),
        (
            "templated_adb_executable",
            """
            - name: Templated adb binary
              ansible.builtin.command:
                argv: ["{{ adb_bin }}", -s, "{{ dev }}", shell, echo, "$r"]
            """,
        ),
        (
            "prefixed_stayturgid_adb_bin",
            """
            - name: Prefixed adb binary var
              ansible.builtin.command:
                argv: ["{{ stayturgid_adb_bin }}", -s, "{{ dev }}", shell, echo, "$r"]
            """,
        ),
        (
            "prefixed_bootstrap_adb",
            """
            - name: Leading-underscore adb var
              ansible.builtin.command:
                argv: ["{{ _bootstrap_adb }}", -s, "{{ dev }}", shell, echo, "$r"]
            """,
        ),
        (
            "legacy_command_module",
            """
            - name: Legacy command module
              ansible.legacy.command:
                argv: [adb, -s, "{{ dev }}", shell, echo, "$r"]
            """,
        ),
        (
            "full_path_adb_executable",
            """
            - name: Absolute adb path
              ansible.builtin.command:
                argv: [/opt/homebrew/bin/adb, -s, dev, shell, echo, "$r"]
            """,
        ),
    ],
)
def test_detector_catches_unsafe_adb_shell_tasks(name: str, yaml_text: str):
    data = yaml.safe_load(yaml_text)
    violations = find_adb_shell_violations(data, f"synthetic/{name}.yml")
    assert len(violations) == 1, f"{name}: expected 1 violation, got {violations!r}"


@pytest.mark.parametrize(
    ("name", "yaml_text"),
    [
        (
            "argv_with_expand_false",
            """
            - name: Safe argv
              ansible.builtin.command:
                argv: [adb, -s, "{{ dev }}", shell, 'echo "$HOME"']
                expand_argument_vars: false
            """,
        ),
        (
            "cmd_with_expand_false",
            """
            - name: Safe cmd
              ansible.builtin.command:
                cmd: adb -s {{ dev }} shell echo "$HOME"
                expand_argument_vars: false
            """,
        ),
        (
            "non_adb_command",
            """
            - name: Plain id
              ansible.builtin.command: id -un
            """,
        ),
        (
            "adb_devices",
            """
            - name: List devices
              ansible.builtin.command:
                argv: [adb, devices]
            """,
        ),
        (
            "adb_uninstall",
            """
            - name: Uninstall package
              ansible.builtin.command:
                argv: [adb, -s, dev, uninstall, com.example.app]
            """,
        ),
        (
            "adb_push_named_shell",
            """
            - name: Push file literally named shell
              ansible.builtin.command:
                argv: [adb, -s, dev, push, shell, /data/local/tmp/shell]
            """,
        ),
        (
            "python_taking_adb_shell_args",
            """
            - name: Python helper
              ansible.builtin.command:
                argv: [python3, script.py, --adb, shell]
            """,
        ),
        (
            "templated_unrelated_badboy",
            """
            - name: Unrelated variable containing adb substring
              ansible.builtin.command:
                argv: ["{{ badboy }}", -s, dev, shell, echo, hi]
            """,
        ),
        (
            "templated_unrelated_broadband",
            """
            - name: Unrelated variable broadband containing adb substring
              ansible.builtin.command:
                argv: ["{{ broadband }}", -s, dev, shell, echo, hi]
            """,
        ),
    ],
)
def test_detector_allows_safe_or_non_adb_shell_tasks(name: str, yaml_text: str):
    data = yaml.safe_load(yaml_text)
    violations = find_adb_shell_violations(data, f"synthetic/{name}.yml")
    assert violations == [], f"{name}: expected 0 violations, got {violations!r}"
