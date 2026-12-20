"""Parity checks between shipped stayturgid.termux modules and module docs (#309)."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
MODULES_DIR = REPO / "ansible_collections/stayturgid/termux/plugins/modules"
DOCS_DIR = REPO / "docs/ansible/collections/modules"
SCREEN_READY_MODULE = MODULES_DIR / "termux_screen_ready.py"
SCREEN_READY_DOC = DOCS_DIR / "termux_screen_ready.md"


def shipped_termux_modules() -> list[Path]:
    return sorted(
        path for path in MODULES_DIR.glob("*.py") if path.name != "__init__.py" and not path.name.startswith("_")
    )


def _load_yaml_constant(path: Path, name: str) -> dict[str, Any]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets = [node.target.id]
            value = node.value
        else:
            continue
        if name in targets:
            assert isinstance(value, ast.Constant) and isinstance(value.value, str), (
                f"{path.name}: {name} must be a string literal"
            )
            data = yaml.safe_load(value.value)
            assert isinstance(data, dict), f"{path.name}: {name} YAML must parse to a mapping"
            return data
    raise AssertionError(f"{path.name}: missing top-level {name} assignment")


def _section_table_keys(markdown: str, heading: str) -> set[str]:
    match = re.search(rf"^## {re.escape(heading)}\s*$(.*?)(?=^## |\Z)", markdown, flags=re.MULTILINE | re.DOTALL)
    assert match is not None, f"missing '## {heading}' section"
    return set(re.findall(r"^\|\s*`([^`]+)`\s*\|", match.group(1), flags=re.MULTILINE))


def test_shipped_termux_modules_list_includes_screen_ready() -> None:
    stems = {path.stem for path in shipped_termux_modules()}
    assert "termux_screen_ready" in stems


def test_every_termux_module_has_doc() -> None:
    missing = [path.stem for path in shipped_termux_modules() if not (DOCS_DIR / f"{path.stem}.md").is_file()]
    assert missing == [], f"missing module docs under {DOCS_DIR.relative_to(REPO)}: {', '.join(missing)}"


def test_termux_screen_ready_doc_covers_all_options() -> None:
    documentation = _load_yaml_constant(SCREEN_READY_MODULE, "DOCUMENTATION")
    options = documentation["options"]
    assert isinstance(options, dict) and options
    expected = set(options.keys())
    documented = _section_table_keys(SCREEN_READY_DOC.read_text(encoding="utf-8"), "Parameters")
    missing = sorted(expected - documented)
    assert missing == [], f"termux_screen_ready.md missing option(s): {', '.join(missing)}"


def test_termux_screen_ready_doc_covers_all_return_keys() -> None:
    returns = _load_yaml_constant(SCREEN_READY_MODULE, "RETURN")
    assert returns
    expected = set(returns.keys())
    documented = _section_table_keys(SCREEN_READY_DOC.read_text(encoding="utf-8"), "Return values")
    missing = sorted(expected - documented)
    assert missing == [], f"termux_screen_ready.md missing return key(s): {', '.join(missing)}"
