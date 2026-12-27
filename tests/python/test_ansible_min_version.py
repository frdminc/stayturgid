"""Guard that role min_ansible_version metadata matches pyproject.toml and requirements.txt.

pyproject.toml and tests/python/requirements.txt require ansible-core>=2.16,<2.22,
so every role meta/main.yml declaring galaxy_info.min_ansible_version must advertise
at least (2, 16) rather than stale 2.14.x values (Refs #336).
"""

from __future__ import annotations

import math
import re
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT_TOML = REPO_ROOT / "pyproject.toml"
REQUIREMENTS_TXT = REPO_ROOT / "tests" / "python" / "requirements.txt"
META_ROOTS = (REPO_ROOT / "ansible", REPO_ROOT / "ansible_collections")
MIN_ANSIBLE_VERSION = (2, 16)

_INT_PART = r"(?:0|[1-9]\d*)"
_VERSION_RE = re.compile(rf"({_INT_PART})\.({_INT_PART})(?:\.{_INT_PART})?")
_INLINE_COMMENT_RE = re.compile(r"\s+#.*$")
_ANSIBLE_CORE_DEP_RE = re.compile(r"^ansible-core(?=\s|[<>=!~]|$)(.*)$")
_SPEC_CLAUSE_RE = re.compile(r"^(===|==|~=|>=|<=|!=|>|<)\s*(\S+)$")
_LOWER_BOUND_OPS = frozenset({">=", "==", "~=", ">"})
_NON_LOWER_BOUND_OPS = frozenset({"<", "<=", "!="})


def parse_min_ansible_version(value: object) -> tuple[int, int]:
    """Parse galaxy_info.min_ansible_version into (major, minor)."""
    if value is None or isinstance(value, bool):
        raise ValueError(f"missing or invalid min_ansible_version: {value!r}")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite min_ansible_version: {value!r}")
        raw = str(value)
    elif isinstance(value, int):
        if value < 0:
            raise ValueError(f"negative min_ansible_version: {value!r}")
        return (value, 0)
    elif isinstance(value, str):
        raw = value.strip()
    else:
        raise ValueError(f"unsupported min_ansible_version type {type(value).__name__}: {value!r}")

    match = _VERSION_RE.fullmatch(raw)
    if not match:
        raise ValueError(f"unparseable min_ansible_version: {value!r}")
    return (int(match.group(1)), int(match.group(2)))


def _is_supported_min_version(value: object) -> bool:
    return parse_min_ansible_version(value) >= MIN_ANSIBLE_VERSION


def _extract_ansible_core_spec(entries: list[str], source: Path) -> tuple[str, tuple[int, int]]:
    matches: list[str] = []
    for entry in entries:
        stripped = entry.strip()
        if not stripped or stripped.startswith("#"):
            continue
        without_comment = _INLINE_COMMENT_RE.sub("", stripped).strip()
        if not without_comment:
            continue
        req_part = without_comment.split(";", 1)[0].strip()
        dep_match = _ANSIBLE_CORE_DEP_RE.match(req_part)
        if dep_match:
            matches.append(dep_match.group(1).strip())
    assert len(matches) == 1, f"{source}: expected exactly one ansible-core entry, found {matches!r}"
    spec = matches[0]
    assert spec, f"{source}: ansible-core entry missing version specifier"

    lower_bounds: list[tuple[int, int]] = []
    exact_bounds: list[tuple[int, int]] = []
    for raw_clause in spec.split(","):
        clause = raw_clause.strip()
        assert clause, f"{source}: empty clause in ansible-core specifier: {spec!r}"
        clause_match = _SPEC_CLAUSE_RE.match(clause)
        assert clause_match, f"{source}: unsupported or malformed ansible-core clause: {clause!r}"
        op, raw_version = clause_match.group(1), clause_match.group(2)
        if op in _LOWER_BOUND_OPS:
            parsed = parse_min_ansible_version(raw_version)
            lower_bounds.append(parsed)
            if op == "==":
                exact_bounds.append(parsed)
        elif op not in _NON_LOWER_BOUND_OPS:
            raise AssertionError(f"{source}: unsupported ansible-core operator {op!r} in {spec!r}")

    assert lower_bounds, f"{source}: ansible-core entry missing lower bound (>=, ==, ~=, or >): {spec!r}"
    effective_min = max(lower_bounds)
    for exact in exact_bounds:
        assert exact >= effective_min, f"{source}: contradictory ansible-core specifier: {spec!r}"
    return spec, effective_min


def _iter_meta_main_files() -> list[Path]:
    files: list[Path] = []
    for root in META_ROOTS:
        for filename in ("meta/main.yml", "meta/main.yaml"):
            files.extend(root.rglob(filename))
    return sorted(files)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2.16", (2, 16)),
        ("2.16.0", (2, 16)),
        ("2.17", (2, 17)),
        (" 2.16.3 ", (2, 16)),
        (2.16, (2, 16)),
        (2.17, (2, 17)),
        (3, (3, 0)),
    ],
)
def test_parse_min_ansible_version_accepts_supported_values(raw: object, expected: tuple[int, int]) -> None:
    parsed = parse_min_ansible_version(raw)
    assert parsed == expected
    assert _is_supported_min_version(raw) is True


@pytest.mark.parametrize("raw", ["2.14", "2.15", "2.15.9", 2.14, 2])
def test_min_ansible_version_rejects_older_versions(raw: object) -> None:
    assert _is_supported_min_version(raw) is False


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        "2",
        "02.16",
        "2.06",
        "2.16.01",
        "2.16.0.1",
        "abc",
        "2.16.x",
        "2.16rc1",
        True,
        False,
        -1,
        float("nan"),
        float("inf"),
        ["2.16"],
        {},
    ],
)
def test_parse_min_ansible_version_rejects_unparseable_or_missing(raw: object) -> None:
    with pytest.raises(ValueError):
        parse_min_ansible_version(raw)


@pytest.mark.parametrize(
    ("entry", "expected_spec", "expected_min"),
    [
        ("ansible-core>=2.16,<2.22  # pin reason", ">=2.16,<2.22", (2, 16)),
        ('ansible-core>=2.16,<2.22; python_version >= "3.11"', ">=2.16,<2.22", (2, 16)),
        ('ansible-core>=2.16,<2.22; python_version >= "3.11" # CI pin', ">=2.16,<2.22", (2, 16)),
        ("ansible-core==2.16", "==2.16", (2, 16)),
        ("ansible-core~=2.16", "~=2.16", (2, 16)),
        ("ansible-core>2.16", ">2.16", (2, 16)),
        ("ansible-core==2.14", "==2.14", (2, 14)),
        ("ansible-core~=2.14", "~=2.14", (2, 14)),
        ("ansible-core>=2.15,>=2.16", ">=2.15,>=2.16", (2, 16)),
    ],
)
def test_extract_ansible_core_spec_handles_comments_markers_and_operators(
    entry: str, expected_spec: str, expected_min: tuple[int, int]
) -> None:
    spec, parsed_min = _extract_ansible_core_spec([entry], Path("requirements.txt"))
    assert spec == expected_spec
    assert parsed_min == expected_min


@pytest.mark.parametrize(
    ("entry", "exc_type"),
    [
        ("ansible-core===2.16", AssertionError),
        ("ansible-core>=2.16,==2.14", AssertionError),
        ("ansible-core<2.22", AssertionError),
        ("ansible-core", AssertionError),
        ("ansible-core==02.16", ValueError),
        ("ansible-core>=2.16.0.1", ValueError),
        ("ansible-core-extra>=2.16", AssertionError),
    ],
)
def test_extract_ansible_core_spec_rejects_invalid_or_unsupported(entry: str, exc_type: type[Exception]) -> None:
    with pytest.raises(exc_type):
        _extract_ansible_core_spec([entry], Path("requirements.txt"))


def test_iter_meta_main_files_includes_yml_and_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ansible_meta = tmp_path / "ansible" / "roles" / "a" / "meta" / "main.yml"
    collection_meta = tmp_path / "ansible_collections" / "ns" / "col" / "roles" / "b" / "meta" / "main.yaml"
    for path in (ansible_meta, collection_meta):
        path.parent.mkdir(parents=True)
        path.write_text("galaxy_info:\n  min_ansible_version: '2.16'\n", encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "META_ROOTS", (tmp_path / "ansible", tmp_path / "ansible_collections"))
    assert _iter_meta_main_files() == sorted([ansible_meta, collection_meta])


def test_role_meta_min_ansible_version_at_least_2_16() -> None:
    meta_files = _iter_meta_main_files()
    assert meta_files, "no meta/main.yml or meta/main.yaml files found under ansible/ or ansible_collections/"

    checked: list[Path] = []
    failures: list[str] = []
    for path in meta_files:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            continue
        galaxy_info = data.get("galaxy_info")
        if not isinstance(galaxy_info, dict) or "min_ansible_version" not in galaxy_info:
            continue
        checked.append(path)
        raw_version = galaxy_info["min_ansible_version"]
        rel = path.relative_to(REPO_ROOT)
        try:
            parsed = parse_min_ansible_version(raw_version)
        except ValueError as exc:
            failures.append(f"{rel}: {exc}")
            continue
        if parsed < MIN_ANSIBLE_VERSION:
            failures.append(
                f"{rel}: min_ansible_version={raw_version!r} parses as {parsed}, expected >= {MIN_ANSIBLE_VERSION}"
            )

    assert checked, "no meta/main.yml or meta/main.yaml files declared galaxy_info.min_ansible_version"
    assert not failures, "Stale or invalid galaxy_info.min_ansible_version entries:\n" + "\n".join(failures)


def test_pyproject_and_requirements_declare_ansible_core_2_16_plus() -> None:
    pyproject_data = tomllib.loads(PYPROJECT_TOML.read_text(encoding="utf-8"))
    deps = pyproject_data["project"]["dependencies"]
    pyproject_spec, pyproject_min = _extract_ansible_core_spec(deps, PYPROJECT_TOML)

    req_lines = REQUIREMENTS_TXT.read_text(encoding="utf-8").splitlines()
    req_spec, req_min = _extract_ansible_core_spec(req_lines, REQUIREMENTS_TXT)

    assert pyproject_min >= MIN_ANSIBLE_VERSION, (
        f"pyproject.toml ansible-core lower bound {pyproject_min} < {MIN_ANSIBLE_VERSION}"
    )
    assert req_min >= MIN_ANSIBLE_VERSION, (
        f"tests/python/requirements.txt ansible-core lower bound {req_min} < {MIN_ANSIBLE_VERSION}"
    )
    assert pyproject_spec == req_spec, (
        f"ansible-core specifier drift: pyproject.toml has {pyproject_spec!r}, "
        f"tests/python/requirements.txt has {req_spec!r}"
    )
