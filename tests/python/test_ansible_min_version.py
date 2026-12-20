"""Guard that role min_ansible_version metadata matches pyproject.toml and requirements.txt.

pyproject.toml and tests/python/requirements.txt require ansible-core>=2.16,<2.22,
so every role meta/main.yml declaring galaxy_info.min_ansible_version must advertise
at least (2, 16) rather than stale 2.14.x values (Refs #336).
"""

from __future__ import annotations

import math
import re
import tomllib
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT_TOML = REPO_ROOT / "pyproject.toml"
REQUIREMENTS_TXT = REPO_ROOT / "tests" / "python" / "requirements.txt"
META_ROOTS = (REPO_ROOT / "ansible", REPO_ROOT / "ansible_collections")
MIN_ANSIBLE_VERSION = (2, 16)

_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.\d+)*")
_ANSIBLE_CORE_DEP_RE = re.compile(r"^ansible-core\s*([^;]+)$")
_GTE_BOUND_RE = re.compile(r">=\s*(\d+\.\d+(?:\.\d+)*)")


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
        dep_match = _ANSIBLE_CORE_DEP_RE.match(stripped)
        if dep_match:
            matches.append(dep_match.group(1).strip())
    assert len(matches) == 1, f"{source}: expected exactly one ansible-core entry, found {matches!r}"
    spec = matches[0]
    bound_match = _GTE_BOUND_RE.search(spec)
    assert bound_match, f"{source}: ansible-core entry missing '>=' lower bound: {spec!r}"
    return spec, parse_min_ansible_version(bound_match.group(1))


def _iter_meta_main_files() -> list[Path]:
    files: list[Path] = []
    for root in META_ROOTS:
        files.extend(root.rglob("meta/main.yml"))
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
    [None, "", "   ", "2", "abc", "2.16.x", "2.16rc1", True, False, -1, float("nan"), float("inf"), ["2.16"], {}],
)
def test_parse_min_ansible_version_rejects_unparseable_or_missing(raw: object) -> None:
    with pytest.raises(ValueError):
        parse_min_ansible_version(raw)


def test_role_meta_min_ansible_version_at_least_2_16() -> None:
    meta_files = _iter_meta_main_files()
    assert meta_files, "no meta/main.yml files found under ansible/ or ansible_collections/"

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

    assert checked, "no meta/main.yml files declared galaxy_info.min_ansible_version"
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
