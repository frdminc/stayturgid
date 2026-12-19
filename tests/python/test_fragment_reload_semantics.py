"""Assert fragment-content-change reload detection (M1-F MF-4).

Caddy imports fragments at load and vector reads its fragment --config files
at start (no-copy, design §1.3); neither is tracked by the base config or
plist change registers. Each role's "Reload <app> on fragment-content
change" task is a self-contained shell script that hashes its fragment
inputs (passed in via `environment:`, not inline Jinja) against a recorded
state file. This test extracts that script verbatim from the role's
tasks/main.yml and runs it directly against a scratch directory (no ansible
execution) to prove a fragment byte edit flips changed=false -> changed=true.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLES_DIR = ROOT / "ansible" / "roles"

# Role shell scripts target the macOS control node and call Homebrew GNU tools
# by their g* names. On Linux those tools ship under the bare names, so shim
# only missing g* names into a scratch dir rather than broadening the roles.
_GNU_TOOL_FALLBACKS = {
    "gsort": "sort",
    "gawk": "awk",
}


@pytest.fixture(scope="module")
def gnu_shim_dir(tmp_path_factory: pytest.TempPathFactory) -> Path | None:
    if not sys.platform.startswith("linux"):
        return None
    base_path = os.environ.get("PATH") or os.defpath
    search_path = os.pathsep.join(["/opt/homebrew/bin", base_path])
    shim_dir = tmp_path_factory.mktemp("gnu-bin")
    created = False
    for gnu_name, bare_name in _GNU_TOOL_FALLBACKS.items():
        if shutil.which(gnu_name, path=search_path) is not None:
            continue
        bare_path = shutil.which(bare_name, path=base_path)
        if bare_path is None:
            raise FileNotFoundError(f"neither {gnu_name!r} nor {bare_name!r} found on PATH")
        (shim_dir / gnu_name).symlink_to(os.path.abspath(bare_path))
        created = True
    return shim_dir if created else None


def _reload_task(app: str) -> dict:
    path = ROLES_DIR / f"serverapp_{app}" / "tasks" / "main.yml"
    tasks = yaml.safe_load(path.read_text(encoding="utf-8"))
    matches = [t for t in tasks if t.get("name", "") == f"Reload {app} on fragment-content change"]
    assert len(matches) == 1, f"expected exactly one fragment-reload task for {app}"
    return matches[0]


def _strip_raw_markers(script: str) -> str:
    # The role wraps the script body in {% raw %}/{% endraw %} so Ansible's
    # Jinja templar doesn't choke on bash's ${#arr[@]} (contains a literal
    # "{#"). Extracted verbatim, those markers are just inert text to bash.
    lines = [line for line in script.splitlines() if line.strip() not in {"{% raw %}", "{% endraw %}"}]
    return "\n".join(lines)


def _run(script: str, extra_env: dict[str, str], shim_dir: Path | None = None) -> str:
    script = _strip_raw_markers(script)
    env = {**os.environ, **extra_env}
    if shim_dir is not None:
        env["PATH"] = os.pathsep.join([str(shim_dir), env.get("PATH") or os.defpath])
    result = subprocess.run(
        ["/bin/bash", "-c", script],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return result.stdout.strip()


def test_caddy_fragment_byte_change_flips_reload(tmp_path: Path, gnu_shim_dir: Path | None) -> None:
    frag_dir = tmp_path / "fragments" / "caddy"
    frag_dir.mkdir(parents=True)
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    frag_file = frag_dir / "stayturgid.caddy"
    frag_file.write_text("route /a { respond 200 }\n", encoding="utf-8")

    task = _reload_task("caddy")
    script = task["ansible.builtin.shell"]["cmd"]
    env = {
        "FRAGMENT_GLOB": str(frag_dir / "*.caddy"),
        "STATE_FILE": str(config_dir / ".fragments.sha256"),
    }
    assert set(task["environment"]) == {"FRAGMENT_GLOB", "STATE_FILE"}

    assert _run(script, env, gnu_shim_dir) == "changed"  # no prior state file
    assert _run(script, env, gnu_shim_dir) == "unchanged"  # same content, second run

    frag_file.write_text(frag_file.read_text(encoding="utf-8") + "# one more byte\n", encoding="utf-8")
    assert _run(script, env, gnu_shim_dir) == "changed"  # content edited
    assert _run(script, env, gnu_shim_dir) == "unchanged"  # settles again


def test_vector_fragment_byte_change_flips_reload(tmp_path: Path, gnu_shim_dir: Path | None) -> None:
    frag_dir = tmp_path / "fragments" / "vector"
    frag_dir.mkdir(parents=True)
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    sources = frag_dir / "stayturgid_sources.yaml"
    sinks = frag_dir / "stayturgid_sinks.yaml"
    sources.write_text("sources: {}\n", encoding="utf-8")
    sinks.write_text("sinks: {}\n", encoding="utf-8")

    task = _reload_task("vector")
    script = task["ansible.builtin.shell"]["cmd"]
    env = {
        "FRAGMENT_CONFIGS": f"{sources},{sinks}",
        "STATE_FILE": str(config_dir / ".fragments.sha256"),
    }
    assert set(task["environment"]) == {"FRAGMENT_CONFIGS", "STATE_FILE"}

    assert _run(script, env, gnu_shim_dir) == "changed"  # no prior state file
    assert _run(script, env, gnu_shim_dir) == "unchanged"  # same content, second run

    sinks.write_text(sinks.read_text(encoding="utf-8") + "# one more byte\n", encoding="utf-8")
    assert _run(script, env, gnu_shim_dir) == "changed"  # content edited
    assert _run(script, env, gnu_shim_dir) == "unchanged"  # settles again
