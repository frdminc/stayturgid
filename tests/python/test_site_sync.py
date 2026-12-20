"""Focused tests for site-sync (Site Contract v1 acceptance test 3 + safety)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.site_contract import site_init as si
from control.site_contract import site_sync as ss

FIXED_VERSION = "9.9.9-test"
FIXED_COMMIT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
FIXED_SYNCED = "2026-07-19T12:00:00Z"

MANAGED_PATHS = {
    "generated/stayturgid/README.md",
    "generated/stayturgid/fragments/.keep",
    "generated/stayturgid/fragments/caddy/stayturgid.caddy",
    "generated/stayturgid/fragments/vector/stayturgid_sources.yaml",
    "generated/stayturgid/fragments/vector/stayturgid_sinks.yaml",
    "generated/stayturgid/fragments/grafana/datasources/stayturgid.yaml",
    "generated/stayturgid/fragments/grafana/dashboards/provider.yaml",
    "generated/stayturgid/fragments/grafana/dashboards/json/stayturgid-fleet.json",
    "generated/stayturgid/fragments/grafana/alerting/rules.yaml",
    "generated/stayturgid/fragments/olivetin/stayturgid_actions.yaml",
    "generated/stayturgid/inventory/placeholder_inventory.yml",
    "generated/stayturgid/inventory/group_vars/all.yml",
    "generated/stayturgid/inventory/group_vars/android_11.yml",
    "generated/stayturgid/inventory/group_vars/android_16.yml",
    "generated/stayturgid/inventory/group_vars/model_galaxy_s24.yml",
    "generated/stayturgid/inventory/group_vars/model_idea_tab_11.yml",
    "generated/stayturgid/inventory/group_vars/model_kindle_hd8.yml",
    "generated/stayturgid/inventory/group_vars/model_pixel_7a.yml",
    "generated/stayturgid/inventory/group_vars/model_titan_2.yml",
    "generated/stayturgid/inventory/group_vars/oneui_7.yml",
    "generated/stayturgid/inventory/group_vars/vendor_amazon.yml",
    "generated/stayturgid/inventory/group_vars/vendor_google.yml",
    "generated/stayturgid/inventory/group_vars/vendor_samsung.yml",
    "generated/stayturgid/inventory/group_vars/stayturgid.yml",
}
LOCKFILE = "generated/stayturgid/.lockfile.yml"


def _snapshot(path: Path) -> dict[str, bytes | None]:
    if not path.exists():
        return {}
    out: dict[str, bytes | None] = {}
    for item in sorted(path.rglob("*")):
        rel = item.relative_to(path).as_posix()
        if item.is_dir():
            out[rel + "/"] = None
        else:
            out[rel] = item.read_bytes()
    return out


def _init_site(tmp_path: Path, name: str = "example") -> Path:
    dest = tmp_path / f"site-{name}"
    err = io.StringIO()
    code = si.run_site_init(
        sitename=name,
        dir_path=str(dest),
        mode="apply",
        product_root=ROOT,
        env={},
        stdout=io.StringIO(),
        stderr=err,
    )
    assert code == si.EXIT_OK, err.getvalue()
    return dest


def _run_api(
    *,
    dir_path: str | None = None,
    mode: str = "apply",
    force_generated: bool | str = False,
    env: dict[str, str] | None = None,
    manifest_path: Path | None = None,
    product_version: str | None = FIXED_VERSION,
    product_commit: str | None = FIXED_COMMIT,
    synced: str | None = FIXED_SYNCED,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = ss.run_site_sync(
        dir_path=dir_path,
        mode=mode,
        force_generated=force_generated,
        product_root=ROOT,
        env=env if env is not None else {},
        manifest_path=manifest_path,
        product_version=product_version,
        product_commit=product_commit,
        synced=synced,
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


def _run_cli(args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "control.site_contract.site_sync", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=full_env,
    )


def _parse_actions(stdout: str) -> dict[str, str]:
    actions: dict[str, str] = {}
    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split(maxsplit=1)
        assert len(parts) == 2, line
        actions[parts[1]] = parts[0]
    return actions


def _write_reduced_manifest(path: Path, *, keep: list[str]) -> None:
    """Write a manifest listing only the given managed relative paths."""
    full = yaml.safe_load((ROOT / "control/site_contract/sync_manifest.yml").read_text(encoding="utf-8"))
    files = [item for item in full["files"] if item["path"] in keep]
    assert files, "keep list must match at least one real manifest entry"
    full["files"] = files
    path.write_text(yaml.safe_dump(full, default_flow_style=False, sort_keys=False), encoding="utf-8")


# --- dry-run: actions, no writes -------------------------------------------


def test_dry_run_lists_actions_and_writes_nothing(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    before = _snapshot(dest)

    code, stdout, stderr = _run_api(dir_path=str(dest), mode="dry-run")
    assert code == ss.EXIT_OK, stderr
    assert _snapshot(dest) == before

    actions = _parse_actions(stdout)
    assert set(actions) == MANAGED_PATHS | {LOCKFILE}
    assert all(actions[p] == "create" for p in MANAGED_PATHS)
    assert actions[LOCKFILE] == "create"


def test_dry_run_via_cli_module(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    before = _snapshot(dest)
    result = _run_cli(["--dir", str(dest), "--mode", "dry-run"])
    assert result.returncode == 0, result.stderr
    assert "create" in result.stdout
    assert _snapshot(dest) == before


# --- apply: create lockfile + files; second apply no-op --------------------


def test_apply_creates_generated_and_lockfile_second_apply_noop(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    user_marker = dest / "docs" / "operator-note.md"
    user_marker.write_text("user owned\n", encoding="utf-8")
    outside_before = user_marker.read_bytes()

    code, _stdout, stderr = _run_api(dir_path=str(dest), mode="apply")
    assert code == ss.EXIT_OK, stderr

    for rel in MANAGED_PATHS:
        assert (dest / rel).is_file(), rel
    lock_path = dest / LOCKFILE
    assert lock_path.is_file()
    lock = yaml.safe_load(lock_path.read_text(encoding="utf-8"))
    assert lock["contract_version"] == 1
    assert lock["product"] == "stayturgid"
    assert lock["product_version"] == FIXED_VERSION
    assert lock["product_commit"] == FIXED_COMMIT
    assert lock["synced"] == FIXED_SYNCED
    assert {item["path"] for item in lock["files"]} == MANAGED_PATHS
    for item in lock["files"]:
        on_disk = (dest / item["path"]).read_bytes()
        assert item["sha256"] == hashlib.sha256(on_disk).hexdigest()

    # User area untouched.
    assert user_marker.read_bytes() == outside_before
    assert (dest / "README.md").is_file()
    assert (dest / "registry/ports.yml").is_file()

    after_first = _snapshot(dest)
    code2, dry_out, stderr2 = _run_api(dir_path=str(dest), mode="apply")
    assert code2 == ss.EXIT_OK, stderr2
    assert _snapshot(dest) == after_first

    code3, dry_out, dry_err = _run_api(dir_path=str(dest), mode="dry-run")
    assert code3 == ss.EXIT_OK, dry_err
    actions = _parse_actions(dry_out)
    assert all(action == "skip" for action in actions.values())


def test_apply_via_just_wrapper(tmp_path: Path) -> None:
    dest = _init_site(tmp_path, name="justsync")
    result = subprocess.run(
        [
            "just",
            "--justfile",
            str(ROOT / "justfile"),
            "--working-directory",
            str(ROOT),
            "site-sync",
            f"dir={dest}",
            "mode=apply",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert (dest / LOCKFILE).is_file()
    assert (dest / "generated/stayturgid/README.md").is_file()


# --- Acceptance test 4: site-map remap ------------------------------------


def test_site_map_remapped_inventory_used_and_default_never_written(tmp_path: Path) -> None:
    dest = tmp_path / "site-mapped"
    dest.mkdir()
    (dest / "site-map.yml").write_text(
        "contract_version: 1\npaths:\n  inventory: ansible/inventories/home/hosts.yml\n",
        encoding="utf-8",
    )
    init_code = si.run_site_init(
        sitename="mapped",
        dir_path=str(dest),
        mode="apply",
        product_root=ROOT,
        env={},
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    assert init_code == si.EXIT_OK
    mapped_inventory = dest / "ansible/inventories/home/hosts.yml"
    assert mapped_inventory.is_file()
    assert not (dest / "inventory").exists()

    code, _, stderr = _run_api(dir_path=str(dest), mode="apply")
    assert code == ss.EXIT_OK, stderr
    generated = (dest / "generated/stayturgid/README.md").read_text(encoding="utf-8")
    assert "ansible/inventories/home/hosts.yml" in generated
    assert not (dest / "inventory").exists()


def test_sync_invalid_auto_discovered_map_exits_1_naming_unknown_key(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    (dest / "site-map.yml").write_text(
        "contract_version: 1\npaths:\n  unknown_path: inventory/hosts.yml\n",
        encoding="utf-8",
    )
    before = _snapshot(dest)
    code, _, stderr = _run_api(dir_path=str(dest), mode="apply")
    assert code == ss.EXIT_PRECONDITION
    assert "unknown_path" in stderr
    assert _snapshot(dest) == before


# --- Acceptance test 3: hand-edit → exit 2; force-generated recovers -------


def test_hand_edit_exits_2_naming_file_force_generated_recovers(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    assert _run_api(dir_path=str(dest), mode="apply")[0] == ss.EXIT_OK

    target = dest / "generated/stayturgid/README.md"
    original = target.read_bytes()
    target.write_text("# hand edited — should trip drift\n", encoding="utf-8")
    user_marker = dest / "docs" / "keep-me.md"
    user_marker.write_text("outside\n", encoding="utf-8")
    before = _snapshot(dest)

    code, stdout, stderr = _run_api(dir_path=str(dest), mode="apply")
    assert code == ss.EXIT_WOULD_OVERWRITE
    assert "README.md" in stderr
    assert "generated/stayturgid/README.md" in stderr or "README.md" in stderr
    assert _snapshot(dest) == before
    assert target.read_text(encoding="utf-8") == "# hand edited — should trip drift\n"
    assert user_marker.read_text(encoding="utf-8") == "outside\n"

    code_dry, dry_out, dry_err = _run_api(dir_path=str(dest), mode="dry-run")
    assert code_dry == ss.EXIT_WOULD_OVERWRITE
    assert any(line.startswith("overwrite") and "README.md" in line for line in dry_out.splitlines())
    assert "README.md" in dry_err
    assert _snapshot(dest) == before

    code_force, _, err_force = _run_api(dir_path=str(dest), mode="apply", force_generated=True)
    assert code_force == ss.EXIT_OK, err_force
    # force re-renders from product (same fixed version/commit → original content)
    assert target.read_bytes() == original
    assert user_marker.read_text(encoding="utf-8") == "outside\n"
    # User area outside generated still present and unchanged.
    assert (dest / "inventory/hosts.yml").is_file()


def test_force_generated_via_cli_flag(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    assert _run_cli(["--dir", str(dest), "--mode", "apply"]).returncode == 0
    readme = dest / "generated/stayturgid/README.md"
    readme.write_text("drift\n", encoding="utf-8")
    blocked = _run_cli(["--dir", str(dest), "--mode", "apply"])
    assert blocked.returncode == 2
    forced = _run_cli(["--dir", str(dest), "--mode", "apply", "--force-generated"])
    assert forced.returncode == 0, forced.stderr
    assert readme.read_text(encoding="utf-8") != "drift\n"


# --- Manifest removal → delete ---------------------------------------------


def test_manifest_removal_lists_delete_then_apply_deletes(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    assert _run_api(dir_path=str(dest), mode="apply")[0] == ss.EXIT_OK
    keep_path = "generated/stayturgid/README.md"
    drop_path = "generated/stayturgid/fragments/.keep"
    assert (dest / drop_path).is_file()

    reduced = tmp_path / "reduced-manifest.yml"
    _write_reduced_manifest(reduced, keep=[keep_path])

    before = _snapshot(dest)
    code_dry, dry_out, dry_err = _run_api(
        dir_path=str(dest),
        mode="dry-run",
        manifest_path=reduced,
    )
    assert code_dry == ss.EXIT_OK, dry_err
    assert _snapshot(dest) == before
    actions = _parse_actions(dry_out)
    assert actions[drop_path] == "delete"
    assert actions[keep_path] == "skip"
    assert actions[LOCKFILE] in {"overwrite", "create", "skip"}

    code_apply, _, err = _run_api(dir_path=str(dest), mode="apply", manifest_path=reduced)
    assert code_apply == ss.EXIT_OK, err
    assert not (dest / drop_path).exists()
    assert (dest / keep_path).is_file()
    lock = yaml.safe_load((dest / LOCKFILE).read_text(encoding="utf-8"))
    assert {item["path"] for item in lock["files"]} == {keep_path}
    # User area untouched.
    assert (dest / "registry/ports.yml").is_file()


def test_manifest_removal_of_hand_edited_file_is_refused_without_force(tmp_path: Path) -> None:
    """The delete path must run the same drift check the overwrite path
    runs: a hand-edited generated file must not be silently destroyed just
    because its manifest entry disappeared (see FINAL-REVIEW finding)."""
    dest = _init_site(tmp_path)
    assert _run_api(dir_path=str(dest), mode="apply")[0] == ss.EXIT_OK
    keep_path = "generated/stayturgid/README.md"
    drop_path = "generated/stayturgid/fragments/.keep"
    target = dest / drop_path
    target.write_text("hand edited — should trip drift on delete too\n", encoding="utf-8")

    reduced = tmp_path / "reduced-manifest.yml"
    _write_reduced_manifest(reduced, keep=[keep_path])

    before = _snapshot(dest)
    code_dry, dry_out, dry_err = _run_api(dir_path=str(dest), mode="dry-run", manifest_path=reduced)
    assert code_dry == ss.EXIT_WOULD_OVERWRITE
    assert drop_path in dry_err
    assert _snapshot(dest) == before

    code, _, stderr = _run_api(dir_path=str(dest), mode="apply", manifest_path=reduced)
    assert code == ss.EXIT_WOULD_OVERWRITE
    assert drop_path in stderr
    assert _snapshot(dest) == before
    assert target.is_file()

    code_force, _, err_force = _run_api(dir_path=str(dest), mode="apply", manifest_path=reduced, force_generated=True)
    assert code_force == ss.EXIT_OK, err_force
    assert not target.exists()


# --- Portable deploy paths -------------------------------------------------


def test_render_paths_use_deploy_names_from_worktrees(tmp_path: Path) -> None:
    site = _init_site(tmp_path)
    site_worktree = tmp_path / "site-task-checkout"
    git = ["git", "-C", str(site)]
    subprocess.run([*git, "init", "--quiet"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    tree = subprocess.check_output([*git, "write-tree"], text=True).strip()
    commit = subprocess.check_output(
        [*git, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit-tree", tree, "-m", "Site fixture"],
        text=True,
    ).strip()
    subprocess.run([*git, "worktree", "add", "--quiet", "--detach", str(site_worktree), commit], check=True)

    product = tmp_path / "product-task-checkout"
    group_vars = Path("ansible/inventory/group_vars")
    shutil.copytree(ROOT / group_vars, product / group_vars)

    plan = ss.build_plan(
        dir_path=str(site_worktree),
        product_root=product,
        product_version=FIXED_VERSION,
        product_commit=FIXED_COMMIT,
        env={"HOME": str(tmp_path), "OPS_ROOT": str(tmp_path)},
    )
    rendered = {item.relative_path: item.content.decode("utf-8") for item in plan.files if item.content is not None}
    actions = rendered[ss.OLIVETIN_FRAGMENT_RELATIVE]
    cd_lines = [line.strip() for line in actions.splitlines() if line.strip().startswith("cd ")]
    assert cd_lines
    assert set(cd_lines) == {"cd ${OPS_ROOT:-/Users/djbclark/ops}/stayturgid"}
    provider = rendered["generated/stayturgid/fragments/grafana/dashboards/provider.yaml"]
    assert "${OPS_ROOT:-/Users/djbclark/ops}/site-example/generated/stayturgid/" in provider


# --- Inventory-controlled values are escaped, not spliced raw -------------


def test_crafted_inventory_names_render_safely_not_corrupted(tmp_path: Path) -> None:
    """host.name / device_label must not be able to break JSON/YAML structure
    or escape their intended shell argument when rendered into fragments
    (see FINAL-REVIEW findings on the grafana dashboard + olivetin actions
    templates)."""
    dest = _init_site(tmp_path)
    crafted_name = 'evil;touch-pwned-marker"}'
    crafted_label = 'Say "hi"\\ and go'
    inventory_doc = {
        "all": {
            "children": {
                "stayturgid": {
                    "hosts": {crafted_name: {"device_label": crafted_label}},
                }
            }
        }
    }
    # Use PyYAML's own dumper (not hand-rolled string quoting — Python str
    # repr() and YAML quoted-scalar escaping rules differ) so the file we
    # write is guaranteed to round-trip back to exactly `crafted_name` /
    # `crafted_label` when site-sync parses it.
    (dest / "inventory/hosts.yml").write_text(
        yaml.safe_dump(inventory_doc, default_flow_style=False, sort_keys=False),
        encoding="utf-8",
    )

    code, _, stderr = _run_api(dir_path=str(dest), mode="apply")
    assert code == ss.EXIT_OK, stderr

    dashboard = json.loads(
        (dest / "generated/stayturgid/fragments/grafana/dashboards/json/stayturgid-fleet.json").read_text(
            encoding="utf-8"
        )
    )
    host_panel = next(p for p in dashboard["panels"] if p.get("id") == 100)
    assert host_panel["title"] == f"{crafted_label} ({crafted_name})"
    assert host_panel["targets"][0]["legendFormat"] == crafted_name
    assert crafted_name in host_panel["targets"][0]["expr"]

    actions_doc = yaml.safe_load(
        (dest / "generated/stayturgid/fragments/olivetin/stayturgid_actions.yaml").read_text(encoding="utf-8")
    )
    deploy_action = next(a for a in actions_doc["actions"] if a["id"].startswith("stayturgid_deploy_"))
    assert deploy_action["title"] == f"Deploy {crafted_label} ({crafted_name})"
    shell_lines = deploy_action["shell"].strip().splitlines()
    deploy_line = next(line for line in shell_lines if line.strip().startswith("just deploy"))
    assert shlex.split(deploy_line.strip()) == ["just", "deploy", crafted_name]


# --- Never writes outside generated/<product>/ -----------------------------


def test_never_writes_outside_generated_product(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    before = {rel: data for rel, data in _snapshot(dest).items() if not rel.startswith("generated/stayturgid/")}
    assert _run_api(dir_path=str(dest), mode="apply")[0] == ss.EXIT_OK
    after = {rel: data for rel, data in _snapshot(dest).items() if not rel.startswith("generated/stayturgid/")}
    assert after == before


# --- docs mode -------------------------------------------------------------


def test_docs_mode_deterministic_generic_only(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    before = _snapshot(dest)

    code1, out1, err1 = _run_api(dir_path=str(dest), mode="docs")
    code2, out2, err2 = _run_api(dir_path=str(tmp_path / "ignored"), mode="docs")
    assert code1 == ss.EXIT_OK, err1
    assert code2 == ss.EXIT_OK, err2
    assert out1 == out2
    assert _snapshot(dest) == before
    assert not (tmp_path / "ignored").exists()

    assert out1.lstrip().startswith("# ")
    assert "site-sync" in out1.lower()
    assert "lockfile" in out1.lower()
    assert "force-generated" in out1.lower() or "--force-generated" in out1
    assert "generated/stayturgid/" in out1
    assert FIXED_VERSION not in out1  # docs uses fixed generic version, not test override
    assert "0.0.0" in out1 or "example" in out1.lower()

    forbidden = [
        "djbclark",
        "site-djbclark",
        str(Path.home()),
        str(ROOT),
        "192.168.",
        "100.64.",
        "100.65.",
        FIXED_COMMIT,
        FIXED_VERSION,
    ]
    lowered = out1.lower()
    for token in forbidden:
        assert token.lower() not in lowered, f"docs leaked {token!r}"


def test_docs_mode_via_cli_no_writes(tmp_path: Path) -> None:
    before = _snapshot(tmp_path)
    result = _run_cli(["--mode", "docs"])
    assert result.returncode == 0, result.stderr
    assert result.stdout.lstrip().startswith("#")
    assert _snapshot(tmp_path) == before


# --- Exit 1: bad dir / missing site / nested / invalid mode ----------------


def test_missing_site_dir_exits_1(tmp_path: Path) -> None:
    missing = tmp_path / "no-such-site"
    code, _, stderr = _run_api(dir_path=str(missing), mode="dry-run")
    assert code == ss.EXIT_PRECONDITION
    assert "error:" in stderr.lower()


def test_nested_in_product_exits_1() -> None:
    nested = ROOT / ".tmp-site-sync-nested-test"
    try:
        if nested.exists():
            shutil.rmtree(nested)
        nested.mkdir()
        code, _, stderr = _run_api(dir_path=str(nested), mode="dry-run")
        assert code == ss.EXIT_PRECONDITION
        assert "nested" in stderr.lower() or "product" in stderr.lower()
    finally:
        if nested.exists():
            shutil.rmtree(nested)


def test_destination_equals_product_exits_1() -> None:
    code, _, stderr = _run_api(dir_path=str(ROOT), mode="dry-run")
    assert code == ss.EXIT_PRECONDITION
    assert "product" in stderr.lower()


def test_discovery_zero_sites_exits_1(tmp_path: Path) -> None:
    code, _, stderr = _run_api(dir_path=None, mode="dry-run", env={"OPS_ROOT": str(tmp_path)})
    assert code == ss.EXIT_PRECONDITION
    assert "no site" in stderr.lower() or "not exist" in stderr.lower() or "found" in stderr.lower()
    assert (tmp_path / "site-private").is_dir()


def test_discovery_multiple_sites_exits_1(tmp_path: Path) -> None:
    (tmp_path / "site-a").mkdir()
    (tmp_path / "site-b").mkdir()
    code, _, stderr = _run_api(dir_path=None, mode="dry-run", env={"OPS_ROOT": str(tmp_path)})
    assert code == ss.EXIT_PRECONDITION
    assert "ambiguous" in stderr.lower() or "multiple" in stderr.lower()


def test_stayturgid_site_dir_resolution(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    code, stdout, stderr = _run_api(
        dir_path=None,
        mode="dry-run",
        env={"STAYTURGID_SITE_DIR": str(dest), "OPS_ROOT": str(tmp_path / "empty-ops")},
    )
    assert code == ss.EXIT_OK, stderr
    assert "create" in stdout
    assert f"site-sync: site directory {dest}" in stderr
    assert "source: STAYTURGID_SITE_DIR" in stderr


def test_discovery_excludes_site_private_and_announces_source(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)

    code, stdout, stderr = _run_api(
        dir_path=None,
        mode="dry-run",
        env={"OPS_ROOT": str(tmp_path)},
    )

    assert code == ss.EXIT_OK, stderr
    assert "create" in stdout
    assert f"site-sync: site directory {dest}" in stderr
    assert "source: site-* discovery" in stderr
    assert (tmp_path / "site-private").is_dir()


def test_mysite_precedes_site_glob(tmp_path: Path) -> None:
    selected = _init_site(tmp_path, "selected")
    _init_site(tmp_path, "other")
    (tmp_path / ".mysite").symlink_to(selected, target_is_directory=True)

    code, _, stderr = _run_api(
        dir_path=None,
        mode="dry-run",
        env={"OPS_ROOT": str(tmp_path)},
    )

    assert code == ss.EXIT_OK, stderr
    assert f"site-sync: site directory {selected}" in stderr
    assert "source: OPS_ROOT/.mysite" in stderr


def test_explicit_private_companion_is_rejected(tmp_path: Path) -> None:
    private = tmp_path / "site-private"
    private.mkdir()

    code, _, stderr = _run_api(
        dir_path=str(private),
        mode="dry-run",
        env={"OPS_ROOT": str(tmp_path)},
    )

    assert code == ss.EXIT_PRECONDITION
    assert "reserved for the private companion" in stderr


def test_invalid_mode_exits_1(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    code, _, stderr = _run_api(dir_path=str(dest), mode="explode")
    assert code == ss.EXIT_PRECONDITION
    assert "mode" in stderr.lower()


def test_cli_exit_codes_matrix(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    assert _run_cli(["--dir", str(dest), "--mode", "docs"]).returncode == 0
    assert _run_cli(["--dir", str(dest), "--mode", "dry-run"]).returncode == 0
    assert _run_cli(["--dir", str(dest), "--mode", "apply"]).returncode == 0
    assert _run_cli(["--dir", str(dest), "--mode", "apply"]).returncode == 0

    (dest / "generated/stayturgid/README.md").write_text("hand\n", encoding="utf-8")
    conflict = _run_cli(["--dir", str(dest), "--mode", "apply"])
    assert conflict.returncode == 2

    missing = _run_cli(["--dir", str(tmp_path / "nope"), "--mode", "dry-run"])
    assert missing.returncode == 1


def test_just_wrapper_dry_run_and_docs(tmp_path: Path) -> None:
    dest = _init_site(tmp_path, name="justmodes")
    dry = subprocess.run(
        ["just", "site-sync", f"dir={dest}", "mode=dry-run"],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert dry.returncode == 0, dry.stderr
    assert "create" in dry.stdout

    docs = subprocess.run(
        ["just", "site-sync", "mode=docs"],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert docs.returncode == 0, docs.stderr
    assert docs.stdout.lstrip().startswith("#")


def test_product_overwrite_when_lock_matches(tmp_path: Path) -> None:
    """Managed file changes with product content → overwrite (not drift)."""
    dest = _init_site(tmp_path)
    assert (
        _run_api(
            dir_path=str(dest),
            mode="apply",
            product_version="1.0.0",
            product_commit="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            synced="2026-01-01T00:00:00Z",
        )[0]
        == ss.EXIT_OK
    )
    first = (dest / "generated/stayturgid/README.md").read_bytes()

    code, stdout, stderr = _run_api(
        dir_path=str(dest),
        mode="dry-run",
        product_version="2.0.0",
        product_commit="cccccccccccccccccccccccccccccccccccccccc",
        synced="2026-02-02T00:00:00Z",
    )
    assert code == ss.EXIT_OK, stderr
    actions = _parse_actions(stdout)
    assert actions["generated/stayturgid/README.md"] == "overwrite"

    code2, _, err2 = _run_api(
        dir_path=str(dest),
        mode="apply",
        product_version="2.0.0",
        product_commit="cccccccccccccccccccccccccccccccccccccccc",
        synced="2026-02-02T00:00:00Z",
    )
    assert code2 == ss.EXIT_OK, err2
    second = (dest / "generated/stayturgid/README.md").read_bytes()
    assert second != first
    assert b"2.0.0" in second
    lock = yaml.safe_load((dest / LOCKFILE).read_text(encoding="utf-8"))
    assert lock["product_version"] == "2.0.0"
    assert lock["product_commit"] == "cccccccccccccccccccccccccccccccccccccccc"


def test_product_file_filter_emits_product_source_verbatim(tmp_path: Path) -> None:
    """A sync template using the product_file filter re-publishes a product
    file verbatim (single source of truth stays in the product)."""
    product = tmp_path / "product"
    (product / "sub").mkdir(parents=True)
    src = product / "sub" / "data.yml"
    src.write_text("---\nkey: value  # product-owned\n", encoding="utf-8")
    tpl = tmp_path / "t.j2"
    tpl.write_text("# header\n{{ 'sub/data.yml' | product_file }}", encoding="utf-8")

    out = ss._render_template(tpl, {"product_root": str(product)}, product_root_path=product).decode("utf-8")
    assert out == "# header\n---\nkey: value  # product-owned\n"


def test_product_file_filter_rejects_path_escape(tmp_path: Path) -> None:
    product = tmp_path / "product"
    product.mkdir()
    (tmp_path / "secret.yml").write_text("nope\n", encoding="utf-8")
    tpl = tmp_path / "t.j2"
    tpl.write_text("{{ '../secret.yml' | product_file }}", encoding="utf-8")
    try:
        ss._render_template(tpl, {"product_root": str(product)}, product_root_path=product)
    except ss.SiteSyncError as exc:
        assert "escapes product root" in str(exc)
    else:
        raise AssertionError("expected SiteSyncError for path escape")


def test_product_file_filter_no_silent_fallback_when_explicit_root_given(tmp_path: Path) -> None:
    product = tmp_path / "product"
    product.mkdir()
    tpl = tmp_path / "t.j2"
    tpl.write_text("{{ 'missing.yml' | product_file }}", encoding="utf-8")
    try:
        ss._render_template(tpl, {"product_root": str(product)}, product_root_path=product)
    except ss.SiteSyncError as exc:
        assert "product_file source missing" in str(exc)
        assert str(product) in str(exc)
    else:
        raise AssertionError("expected SiteSyncError for missing explicit product file")


def test_site_sync_nested_tendcf_public_in_product_does_not_create_private_companion(tmp_path: Path) -> None:
    fake_product = tmp_path / "product"
    fake_product.mkdir()
    nested_pub = fake_product / "tendcf-public-alice"
    nested_pub.mkdir()

    try:
        ss.resolve_site_dir(dir_path=str(nested_pub), product_root=fake_product, env={"HOME": str(tmp_path)})
    except ss.SiteSyncError as exc:
        assert "product" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for product-nested overlay")

    assert not (fake_product / "tendcf-private-alice").exists()


def test_site_sync_missing_tendcf_public_does_not_create_private_companion(tmp_path: Path) -> None:
    missing_root = tmp_path / "does-not-exist"

    try:
        ss.resolve_site_dir(dir_path=str(missing_root / "tendcf-public-typo"), env={"HOME": str(tmp_path)})
    except ss.SiteSyncError as exc:
        assert "does not exist" in str(exc)
    else:
        raise AssertionError("expected SiteSyncError for missing site directory")

    assert not missing_root.exists()


# --- Hardening: symlink / dirfd / macOS alias / atomic perms ---------------


def test_symlinked_manifest_and_version_rejected(tmp_path: Path) -> None:
    real_manifest = tmp_path / "real-manifest.yml"
    real_manifest.write_text((ROOT / "control/site_contract/sync_manifest.yml").read_text(encoding="utf-8"))
    link_manifest = tmp_path / "link-manifest.yml"
    link_manifest.symlink_to(real_manifest)
    try:
        ss.load_manifest(link_manifest)
    except ss.SiteSyncError as exc:
        assert "symlink" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for symlinked manifest")

    fake_product = tmp_path / "fake-product"
    fake_product.mkdir()
    real_version = tmp_path / "version.json"
    real_version.write_text('{"version": "1.2.3"}\n', encoding="utf-8")
    (fake_product / "version.json").symlink_to(real_version)
    try:
        ss.load_product_version(fake_product)
    except ss.SiteSyncError as exc:
        assert "symlink" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for symlinked version.json")


def test_symlinked_generated_file_and_dir_rejected(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    assert _run_api(dir_path=str(dest), mode="apply")[0] == ss.EXIT_OK

    target = dest / "generated/stayturgid/README.md"
    outside = tmp_path / "outside.md"
    outside.write_text("outside\n", encoding="utf-8")
    target.unlink()
    target.symlink_to(outside)

    code, _, stderr = _run_api(dir_path=str(dest), mode="apply", force_generated=True)
    assert code == ss.EXIT_PRECONDITION
    assert "symlink" in stderr.lower()
    assert outside.read_text(encoding="utf-8") == "outside\n"

    # Symlinked intermediate directory under generated/
    target.unlink()
    frag_dir = dest / "generated/stayturgid/fragments"
    shutil.rmtree(frag_dir)
    real_frag = tmp_path / "real-frags"
    real_frag.mkdir()
    frag_dir.symlink_to(real_frag, target_is_directory=True)
    code2, _, stderr2 = _run_api(dir_path=str(dest), mode="dry-run")
    assert code2 == ss.EXIT_PRECONDITION
    assert "symlink" in stderr2.lower()


def test_product_file_filter_rejects_symlink_and_backslash(tmp_path: Path) -> None:
    product = tmp_path / "product"
    product.mkdir()
    outside = tmp_path / "outside.yml"
    outside.write_text("secret: value\n", encoding="utf-8")
    (product / "link.yml").symlink_to(outside)

    tpl_link = tmp_path / "link.j2"
    tpl_link.write_text("{{ 'link.yml' | product_file }}", encoding="utf-8")
    try:
        ss._render_template(tpl_link, {}, product_root_path=product)
    except ss.SiteSyncError as exc:
        assert "symlink" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for symlinked product_file")

    tpl_bs = tmp_path / "bs.j2"
    tpl_bs.write_text("{{ 'sub\\\\data.yml' | product_file }}", encoding="utf-8")
    try:
        ss._render_template(tpl_bs, {}, product_root_path=product)
    except ss.SiteSyncError as exc:
        assert "escapes product root" in str(exc)
    else:
        raise AssertionError("expected SiteSyncError for backslash product_file")


def test_apply_writes_0600_files_0700_dirs_and_leaves_no_temp_files(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    gen_dir = dest / "generated/stayturgid"
    if gen_dir.exists():
        shutil.rmtree(gen_dir)
    code, _, stderr = _run_api(dir_path=str(dest), mode="apply")
    assert code == ss.EXIT_OK, stderr

    assert (gen_dir.stat().st_mode & 0o777) == 0o700
    assert ((gen_dir / "fragments").stat().st_mode & 0o777) == 0o700
    assert ((dest / LOCKFILE).stat().st_mode & 0o777) == 0o600
    assert ((gen_dir / "README.md").stat().st_mode & 0o777) == 0o600
    leftovers = list(gen_dir.rglob(".site-sync-*.tmp"))
    assert leftovers == []


def test_open_dir_nofollow_macos_root_alias_policy(monkeypatch) -> None:
    import errno as errno_mod
    import stat as stat_mod
    from types import SimpleNamespace

    def _run_case(*, platform: str, path: str, link_uid: int, target: str, priv_uid: int, tgt_uid: int) -> None:
        fake_root_fd = 100
        fake_priv_fd = 101
        fake_var_fd = 102
        fake_sub_fd = 103
        closed: list[int] = []

        def fake_open(name, flags, dir_fd=None):
            if name == "/" and dir_fd is None:
                return fake_root_fd
            if name == "var" and dir_fd == fake_root_fd:
                raise OSError(errno_mod.ELOOP, "Too many levels of symbolic links")
            if name == "private" and dir_fd == fake_root_fd:
                return fake_priv_fd
            if name == "var" and dir_fd == fake_priv_fd:
                return fake_var_fd
            if name == "sub" and dir_fd in {fake_var_fd, fake_root_fd}:
                return fake_sub_fd
            raise FileNotFoundError(name)

        def fake_lstat(name, dir_fd=None):
            if name == "var" and dir_fd == fake_root_fd:
                return SimpleNamespace(st_mode=stat_mod.S_IFLNK | 0o755, st_uid=link_uid)
            if name == "sub":
                return SimpleNamespace(st_mode=stat_mod.S_IFLNK | 0o755, st_uid=link_uid)
            raise FileNotFoundError(name)

        def fake_readlink(name, dir_fd=None):
            return target

        def fake_fstat(fd):
            if fd == fake_priv_fd:
                return SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=priv_uid)
            if fd == fake_var_fd:
                return SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=tgt_uid)
            return SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=0)

        def fake_close(fd):
            closed.append(fd)

        with monkeypatch.context() as mp:
            mp.setattr(ss.sys, "platform", platform)
            mp.setattr(ss.os, "open", fake_open)
            mp.setattr(ss.os, "lstat", fake_lstat)
            mp.setattr(ss.os, "readlink", fake_readlink)
            mp.setattr(ss.os, "fstat", fake_fstat)
            mp.setattr(ss.os, "close", fake_close)
            fd = ss._open_dir_nofollow(Path(path), label="test")
            assert fd == fake_sub_fd
            ss._safe_close(fd)
        assert fake_priv_fd in closed
        assert fake_root_fd in closed

    # Allowed on darwin at idx == 0 when root-owned /var -> private/var
    _run_case(platform="darwin", path="/var/sub", link_uid=0, target="private/var", priv_uid=0, tgt_uid=0)

    # Disallowed on non-darwin, non-root uid, wrong target, or non-root /private
    bad_cases: list[dict[str, object]] = [
        dict(platform="linux", path="/var/sub", link_uid=0, target="private/var", priv_uid=0, tgt_uid=0),
        dict(platform="darwin", path="/var/sub", link_uid=501, target="private/var", priv_uid=0, tgt_uid=0),
        dict(platform="darwin", path="/var/sub", link_uid=0, target="evil/var", priv_uid=0, tgt_uid=0),
        dict(platform="darwin", path="/var/sub", link_uid=0, target="private/var", priv_uid=501, tgt_uid=0),
        dict(platform="darwin", path="/var/sub", link_uid=0, target="private/var", priv_uid=0, tgt_uid=501),
    ]
    for kwargs in bad_cases:
        try:
            _run_case(
                platform=str(kwargs["platform"]),
                path=str(kwargs["path"]),
                link_uid=int(str(kwargs["link_uid"])),
                target=str(kwargs["target"]),
                priv_uid=int(str(kwargs["priv_uid"])),
                tgt_uid=int(str(kwargs["tgt_uid"])),
            )
        except ss.SiteSyncError:
            pass
        else:
            raise AssertionError(f"expected SiteSyncError for {kwargs}")


def test_open_dir_nofollow_rejects_macos_alias_at_nonzero_index(monkeypatch) -> None:
    import errno as errno_mod
    import stat as stat_mod
    from types import SimpleNamespace

    def fake_open(name, flags, dir_fd=None):
        if name == "/" and dir_fd is None:
            return 200
        if name == "outer" and dir_fd == 200:
            return 201
        if name == "var" and dir_fd == 201:
            raise OSError(errno_mod.ELOOP, "Too many levels of symbolic links")
        raise FileNotFoundError(name)

    with monkeypatch.context() as mp:
        mp.setattr(ss.sys, "platform", "darwin")
        mp.setattr(ss.os, "open", fake_open)
        mp.setattr(ss.os, "fstat", lambda fd: SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=0))
        mp.setattr(ss.os, "close", lambda fd: None)
        try:
            ss._open_dir_nofollow(Path("/outer/var"), label="test")
        except ss.SiteSyncError as exc:
            assert "symlink" in str(exc).lower()
        else:
            raise AssertionError("expected SiteSyncError for idx > 0 symlink on darwin")


def test_oversized_version_json_and_non_file_lockfile_rejected(tmp_path: Path) -> None:
    fake_product = tmp_path / "product"
    fake_product.mkdir()
    (fake_product / "version.json").write_text('{"version": "' + ("a" * 70_000) + '"}', encoding="utf-8")
    try:
        ss.load_product_version(fake_product)
    except ss.SiteSyncError as exc:
        assert "maximum size" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for oversized version.json")

    dest = _init_site(tmp_path)
    lock_dir = dest / LOCKFILE
    lock_dir.mkdir(parents=True)
    try:
        ss.load_lockfile(dest)
    except ss.SiteSyncError as exc:
        assert "directory" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for directory lockfile")


def test_symlinked_dot_git_rejected_in_site_deploy_name(tmp_path: Path) -> None:
    site = tmp_path / "site-dotgit"
    site.mkdir()
    real_git = tmp_path / "real-git"
    real_git.write_text("gitdir: nowhere\n", encoding="utf-8")
    (site / ".git").symlink_to(real_git)
    try:
        ss._site_deploy_name(site)
    except ss.SiteSyncError as exc:
        assert "symlink" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for symlinked .git")


# --- Hardening: HOME validation --------------------------------------------


def test_home_validation_fails_closed_on_invalid_values(tmp_path: Path) -> None:
    dest = _init_site(tmp_path)
    # Missing HOME falls back to validated Path.home().
    code_ok, _, err_ok = _run_api(dir_path=str(dest), mode="dry-run", env={})
    assert code_ok == ss.EXIT_OK, err_ok

    invalid_homes: list[object] = [
        "",
        None,
        "   ",
        " /leading",
        "/trailing ",
        "relative/home",
        "~",
        "~/sub",
        "/bad\x00home",
        "/bad\x1bhome",
        "/bad\u202ehome",
        "/bad\ud800home",
        "/bad\u2028home",
        "/bad\u2029home",
        "/a/../b",
    ]
    from typing import Any

    for bad in invalid_homes:
        bad_env: Any = {"HOME": bad}
        err_buf = io.StringIO()
        code = ss.run_site_sync(
            dir_path=str(dest),
            mode="dry-run",
            product_root=ROOT,
            env=bad_env,
            product_version=FIXED_VERSION,
            product_commit=FIXED_COMMIT,
            synced=FIXED_SYNCED,
            stdout=io.StringIO(),
            stderr=err_buf,
        )
        stderr = err_buf.getvalue()
        assert code == ss.EXIT_PRECONDITION, f"expected fail-closed for HOME={bad!r}"
        assert "home" in stderr.lower(), stderr


# --- Hardening: YAML / JSON / exact types / bounds -------------------------


def test_yaml_bomb_depth_cycle_surrogate_and_big_int_rejected() -> None:
    # Exponential alias expansion (billion-laughs DAG).
    lines = ["a: &a [x, x]"]
    prev = "a"
    for i in range(1, 20):
        cur = f"n{i}"
        lines.append(f"{cur}: &{cur} [*{prev}, *{prev}]")
        prev = cur
    bomb = "\n".join(lines) + "\n"
    try:
        ss._safe_load_yaml(bomb, source="bomb.yml")
    except ss.SiteSyncError as exc:
        assert "alias expansion" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for YAML alias bomb")

    # Deep nesting > 64.
    deep = ("[" * 70) + "1" + ("]" * 70)
    try:
        ss._safe_load_yaml(deep, source="deep.yml")
    except ss.SiteSyncError as exc:
        assert "nesting depth" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for deep YAML")

    # Cyclic alias.
    try:
        ss._safe_load_yaml("a: &a [*a]\n", source="cycle.yml")
    except ss.SiteSyncError as exc:
        assert "cyclic" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for cyclic YAML")

    # Too many aliases.
    many_aliases = "seed: &s 1\nitems:\n" + "".join("  - *s\n" for _ in range(105))
    try:
        ss._safe_load_yaml(many_aliases, source="aliases.yml")
    except ss.SiteSyncError as exc:
        assert "alias count" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for excessive YAML aliases")

    # Surrogate via YAML escape and raw surrogate.
    for payload in ('s: "\\uD800"\n', "s: \ud800\n"):
        try:
            ss._safe_load_yaml(payload, source="surr.yml")
        except ss.SiteSyncError as exc:
            assert "surrogate" in str(exc).lower()
        else:
            raise AssertionError("expected SiteSyncError for surrogate YAML")

    # 4301-digit decimal int and huge hex int.
    for payload in ("n: " + ("9" * 4301) + "\n", "n: 0x" + ("f" * 3573) + "\n"):
        try:
            ss._safe_load_yaml(payload, source="bigint.yml")
        except ss.SiteSyncError as exc:
            assert "digit" in str(exc).lower()
        else:
            raise AssertionError("expected SiteSyncError for oversized YAML int")

    # Non-finite float.
    for payload in ("v: .inf\n", "v: .nan\n"):
        try:
            ss._safe_load_yaml(payload, source="float.yml")
        except ss.SiteSyncError as exc:
            assert "non-finite" in str(exc).lower()
        else:
            raise AssertionError("expected SiteSyncError for non-finite YAML float")


def test_json_big_int_nonfinite_and_surrogate_rejected() -> None:
    try:
        ss._safe_load_json('{"n": ' + ("9" * 4301) + "}", source="big.json")
    except ss.SiteSyncError as exc:
        assert "digit" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for oversized JSON int")

    try:
        ss._safe_load_json('{"v": NaN}', source="nan.json")
    except ss.SiteSyncError as exc:
        assert "non-finite" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for NaN JSON")

    try:
        ss._safe_load_json('{"s": "\\uD800"}', source="surr.json")
    except ss.SiteSyncError as exc:
        assert "surrogate" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for surrogate JSON")


def test_exact_type_checks_manifest_ports_and_flags(tmp_path: Path) -> None:
    for bad_ver in ("true", "1.0", '"1"'):
        m = tmp_path / f"bad-{bad_ver}.yml"
        m.write_text(
            f"contract_version: {bad_ver}\nproduct: stayturgid\n"
            "files:\n  - path: generated/stayturgid/README.md\n    template: README.md.j2\n",
            encoding="utf-8",
        )
        try:
            ss.load_manifest(m)
        except ss.SiteSyncError as exc:
            assert "integer 1" in str(exc)
        else:
            raise AssertionError(f"expected SiteSyncError for contract_version={bad_ver}")

    ports_doc = {
        "product_defaults": {
            "core": [
                {"service": "bool_port", "port": True},
                {"service": "zero_port", "port": 0},
                {"service": "high_port", "port": 65536},
                {"service": "good_port", "port": 8080},
            ]
        }
    }
    assert ss._ports_by_service(ports_doc) == {"good_port": 8080}

    bad_flags: list[object] = [1, 0, ["1"], "1\x1b[31m"]
    for bad_flag in bad_flags:
        try:
            getattr(ss, "_parse_bool_flag")(bad_flag)
        except ss.SiteSyncError:
            pass
        else:
            raise AssertionError(f"expected SiteSyncError for force_generated={bad_flag!r}")

    # Deeply nested inventory raises SiteSyncError instead of RecursionError.
    cur: dict[str, object] = {"hosts": {"h1": {}}}
    for _ in range(70):
        cur = {"children": {"g": cur}}
    try:
        ss._collect_inventory_hosts({"all": cur})
    except ss.SiteSyncError as exc:
        assert "depth" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for deep inventory nesting")


def test_cli_unknown_flag_and_scrubbed_errors() -> None:
    res = _run_cli(["--unknown-flag"])
    assert res.returncode == ss.EXIT_PRECONDITION
    assert "error:" in res.stderr.lower()

    res_ansi = _run_cli(["mode=bad\x1b[31mvalue"])
    assert res_ansi.returncode == ss.EXIT_PRECONDITION
    assert "\x1b" not in res_ansi.stderr

    res_dash = _run_cli(["mode=--help"])
    assert res_dash.returncode == ss.EXIT_PRECONDITION
    assert "invalid value" in res_dash.stderr.lower()


def test_subprocess_guards_timeout_and_scrubbing(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    captured: list[dict[str, object]] = []

    def fake_run(cmd, **kwargs):
        captured.append({"cmd": cmd, **kwargs})
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

    monkeypatch.setattr(ss.subprocess, "run", fake_run)
    try:
        ss.load_product_commit(repo)
    except ss.SiteSyncError as exc:
        assert "timed out" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError on subprocess timeout")

    assert captured[0]["stdin"] is subprocess.DEVNULL
    assert captured[0]["close_fds"] is True
    timeout_val = captured[0]["timeout"]
    assert isinstance(timeout_val, (int, float)) and timeout_val > 0

    secret_url = "https://" + "u" + ":" + "p" + "@example.com/repo?tok=" + "abc"

    def fake_fail(cmd, **kwargs):
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout=b"",
            stderr=f"\x1b[31mfailed fetching {secret_url}\x1b[0m".encode("utf-8"),
        )

    monkeypatch.setattr(ss.subprocess, "run", fake_fail)
    try:
        ss.load_product_commit(repo)
    except ss.SiteSyncError as exc:
        msg = str(exc)
        assert "\x1b" not in msg
        assert "p@example.com" not in msg
        assert "abc" not in msg
        assert "[REDACTED]" in msg
    else:
        raise AssertionError("expected SiteSyncError on subprocess failure")

    try:
        ss._validate_subprocess_path_arg("-evil", label="product root")
    except ss.SiteSyncError as exc:
        assert "invalid" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for option-injecting path")


# --- Hardening: O(N) sanitization + benchmark ------------------------------


def test_scrub_text_ansi_urls_secrets_and_linear_time() -> None:
    import time

    url_basic = "https://" + "u" + ":" + "p" + "@example.com/path?tok=" + "val" + "#frag"
    url_ipv6 = "http://" + "u" + ":" + "p" + "@[::1]:8080/a?k=v"
    dirty = (
        "\x1b]0;line1\nline2\x07"
        "\x1bP1$q\ndcs\x1b\\"
        "\x1b[31m"
        "\x1b(B"
        + url_basic
        + " "
        + url_ipv6
        + " Authorization: Bearer "
        + "tok"
        + "123"
        + " password="
        + "pw"
        + "123"
        + "\u202e\ud800\u2028ok"
    )
    cleaned = ss._scrub_text(dirty)
    assert "\x1b" not in cleaned
    assert "line2" not in cleaned
    assert "dcs" not in cleaned
    assert "u:" not in cleaned
    assert "val" not in cleaned
    assert "frag" not in cleaned
    assert "k=v" not in cleaned
    assert "tok123" not in cleaned
    assert "pw123" not in cleaned
    assert "\u202e" not in cleaned
    assert "\ud800" not in cleaned
    assert "\u2028" not in cleaned
    assert "https://[REDACTED]@example.com/path?[REDACTED]#[REDACTED]" in cleaned
    assert "http://[REDACTED]@[::1]:8080/a?[REDACTED]" in cleaned
    assert "ok" in cleaned

    plain_50k = "a" * 50_000
    esc_50k = "\x1b " * 25_000
    t0 = time.perf_counter()
    assert len(ss._scrub_text(plain_50k)) == 50_000
    dt_plain = time.perf_counter() - t0
    t1 = time.perf_counter()
    assert "\x1b" not in ss._scrub_text(esc_50k)
    dt_esc = time.perf_counter() - t1
    assert dt_plain < 0.1, f"plain 50k took {dt_plain:.4f}s"
    assert dt_esc < 0.1, f"esc 50k took {dt_esc:.4f}s"


def test_url_scrubber_bypasses_and_preservations() -> None:
    s1 = "SEC" + "RET1"
    s2 = "SEC" + "RET2"
    scheme = "ht" + "tps://"
    clean_url = scheme + "example.com/clean"

    cred_cases = [
        (scheme + "u1:" + s1 + "@example.com," + scheme + "u2:" + s2 + "@example.net", [s1, s2]),
        (scheme + "u1:" + s1 + "@example.com;" + scheme + "u2:" + s2 + "@example.net", [s1, s2]),
        (clean_url + "," + scheme + "u2:" + s2 + "@example.net", [s2]),
        (clean_url + ";" + scheme + "u2:" + s2 + "@example.net", [s2]),
        (scheme + "user:" + "s" + "/" + "w" + "@example.com/path", ["s/w", "user:"]),
        (scheme + "user:" + "s.com" + "/" + "w" + "@example.com/path", ["s.com/w", "user:"]),
        (scheme + "alice.smith:" + "1234" + "/@example.com/repo", ["alice.smith", "1234"]),
        (scheme + "alice.smith:" + s1 + "/@evil.test/repo", ["alice.smith", s1]),
        (scheme + "alice:" + "080" + "/@evil.test/repo", ["alice:", "080"]),
        (scheme + "alice/" + s1 + "@evil.test/repo", ["alice/", s1]),
        (scheme + "alice/" + s1 + "@example.com", ["alice/", s1]),
        (scheme + "alice/" + s1 + "@evilhost/path", ["alice/", s1]),
        (scheme + "proxy.example.com/" + scheme + "u:" + s1 + "/w@evil.test/path", [s1]),
        (scheme + "outer:" + s1 + "@proxy.example.com/go_" + scheme + "inner:" + s2 + "@evil.test/x", [s1, s2]),
        (scheme + "user:" + "p@ss" + "/" + "w" + "@example.com/sub/@alice/repo", ["p@ss", "user:"]),
        (scheme + "user:" + "ht" + "tp://" + s1 + "@example.com/x", [s1, "user:"]),
        (scheme + "example.com/path?access_token=" + s1, [s1]),
        (scheme + "example.com/path?token=" + s1, [s1]),
        (scheme + "example.com/path?access%5Ftoken=" + s1, [s1]),
        (scheme + "example.com/path?access%255Ftoken=" + s1, [s1]),
        (scheme + "example.com/path#id_token=" + s1, [s1]),
        (scheme + "example.com/path;access%255Ftoken=" + s1, [s1]),
        ("#id_token=" + s1, [s1]),
    ]
    for raw, forbidden in cred_cases:
        cleaned = ss._scrub_text(raw)
        assert "[REDACTED]" in cleaned, f"expected redaction for {raw!r}, got {cleaned!r}"
        for secret in forbidden:
            assert secret not in cleaned, f"leaked {secret!r} from {raw!r} -> {cleaned!r}"

    # Verify clean URL adjacent to credentialed URL stays intact.
    mixed = ss._scrub_text(clean_url + "," + scheme + "u2:" + s2 + "@example.net")
    assert mixed.startswith(clean_url + ",")
    assert s2 not in mixed

    # Verify nested path preserves outer proxy and inner host while redacting inner creds.
    nested = ss._scrub_text(scheme + "proxy.example.com/" + scheme + "u:" + s1 + "/w@evil.test/path")
    assert nested == scheme + "proxy.example.com/" + scheme + "[REDACTED]@evil.test/path"

    # Verify user:p@ss/w@example.com/sub/@alice/repo stops redaction at @example.com.
    slash_at = ss._scrub_text(scheme + "user:" + "p@ss" + "/w@example.com/sub/@alice/repo")
    assert slash_at == scheme + "[REDACTED]@example.com/sub/@alice/repo"

    # Verify clean @handle URLs and bare @alice/repo are preserved unchanged.
    preserved = [
        scheme + "[::1]:8080/@alice/repo",
        scheme + "intranet:8080/@alice/repo",
        scheme + "example.com/@alice/repo",
        "@alice/repo",
    ]
    for sample in preserved:
        assert ss._scrub_text(sample) == sample


def test_ansi_stripper_edge_cases_and_auth_header_redaction() -> None:
    ansi_cases = [
        ("\x1b7", ""),
        ("\x1b !b", ""),
        ("\x1b[123", ""),
        ("\x9b123", ""),
        ("\x1b[31 \x1b]0;title\x07ok", "ok"),
        ("\x1b/def", "/def"),
        ("\x1b]0;a\x1b[31mok\x07", ""),
        ("\x1b]0;line1\nline2\x07ok", "ok"),
        ("\x1b]0;line1\nline2\x1b\\ok", "ok"),
        ("\x9d0;line1\nline2\x9cok", "ok"),
        ("\x1bPline1\nline2\x1b\\ok", "ok"),
        ("\x1bXline1\nline2\x1b\\ok", "ok"),
        ("\x1b^line1\nline2\x1b\\ok", "ok"),
        ("\x1b_line1\nline2\x1b\\ok", "ok"),
        ("\x90line1\nline2\x9cok", "ok"),
        ("\x98line1\nline2\x9cok", "ok"),
        ("\x9eline1\nline2\x9cok", "ok"),
        ("\x9fline1\nline2\x9cok", "ok"),
    ]
    for raw, expected in ansi_cases:
        assert ss._scrub_text(raw) == expected, f"ANSI probe {raw!r} failed"

    sec = "single_" + "sec" + "ret"
    assert ss._scrub_text("Authorization: " + sec) == "Authorization: [REDACTED]"
    assert ss._scrub_text("Authorization: " + sec + " failed") == "Authorization: [REDACTED] failed"
    assert ss._scrub_text("Authorization=" + sec) == "Authorization=[REDACTED]"
    assert ss._scrub_text("Authorization: Bearer " + sec) == "Authorization: Bearer [REDACTED]"
    assert ss._scrub_text("Authorization: Basic " + sec) == "Authorization: Basic [REDACTED]"
    assert ss._scrub_text("Authorization: Token " + sec) == "Authorization: Token [REDACTED]"


def test_scrub_text_adversarial_benchmarks() -> None:
    import time

    scheme = "ht" + "tps://"
    cases = [
        ("50k_a", "a" * 50_000),
        ("66k_a", "a" * 66_000),
        ("50k_esc_sp", "\x1b " * 25_000),
        ("esc_50k_sp", "\x1b" + " " * 50_000),
        ("25k_esc_P", "\x1bP" * 25_000),
        ("15k_unterm_osc", "\x1b]0;" * 15_000),
        ("url_slash_at", scheme + ("/" * 30_000) + "@" + ("a" * 10_000)),
        ("50k_csi_0", "\x1b[0" * 16_666),
    ]
    for label, payload in cases:
        t0 = time.perf_counter()
        result = ss._scrub_text(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{label} took {elapsed:.4f}s"
        assert "\x1b" not in result, f"{label} left ESC"


def test_json_prescan_bounds_and_duplicate_keys_rejected(monkeypatch) -> None:
    def fail_loads(*_args, **_kwargs):
        raise AssertionError("json.loads must not be called for out-of-bounds payload")

    monkeypatch.setattr(ss.json, "loads", fail_loads)

    node_bomb = "[" + ("[]," * 100_005) + "1]"
    try:
        ss._safe_load_json(node_bomb, source="nodes.json", max_bytes=2_000_000)
    except ss.SiteSyncError as exc:
        assert "nodes" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for JSON node bomb")

    depth_bomb = ("[" * 70) + "1" + ("]" * 70)
    try:
        ss._safe_load_json(depth_bomb, source="depth.json")
    except ss.SiteSyncError as exc:
        assert "depth" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for deep JSON")

    bigint_bomb = '{"n": ' + ("9" * 4301) + "}"
    try:
        ss._safe_load_json(bigint_bomb, source="bigint.json")
    except ss.SiteSyncError as exc:
        assert "digit" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for oversized JSON int")

    monkeypatch.undo()
    try:
        ss._safe_load_json('{"a": 1, "a": 2}', source="dup.json")
    except ss.SiteSyncError as exc:
        assert "duplicate" in str(exc).lower()
    else:
        raise AssertionError("expected SiteSyncError for duplicate JSON keys")


def test_yaml_duplicate_keys_rejected_and_merge_overrides_preserved(tmp_path: Path) -> None:
    for payload in (
        "a: 1\na: 2\n",
        "1: a\ntrue: b\n",
        "child: {<<: {a: 1, a: 2}}\n",
        "base: &b\n  a: 1\nchild:\n  <<: *b\n  <<: *b\n",
    ):
        try:
            ss._safe_load_yaml(payload, source="dup.yml")
        except ss.SiteSyncError as exc:
            assert "duplicate" in str(exc).lower()
        else:
            raise AssertionError(f"expected SiteSyncError for duplicate YAML keys: {payload!r}")

    merged = ss._safe_load_yaml("base: &b\n  a: 1\n  b: 2\nchild:\n  <<: *b\n  a: 3\n", source="merge.yml")
    assert merged["child"] == {"a": 3, "b": 2}

    # _read_optional_yaml_rel must propagate SiteSyncError instead of returning None.
    site = tmp_path / "site"
    site.mkdir()
    dup_file = site / "hosts.yml"
    dup_file.write_text("a: 1\na: 2\n", encoding="utf-8")
    site_fd = ss._open_dir_nofollow(site, label="site")
    try:
        try:
            ss._read_optional_yaml_rel(site_fd, site, dup_file, label="hosts")
        except ss.SiteSyncError as exc:
            assert "duplicate" in str(exc).lower()
        else:
            raise AssertionError("expected SiteSyncError from _read_optional_yaml_rel on duplicate YAML keys")
    finally:
        ss._safe_close(site_fd)


def test_subprocess_bool_and_float_returncode_rejected(tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace

    repo = tmp_path / "repo"
    repo.mkdir()
    sha = b"abcdef1234567\n"
    for bad_rc in (False, 0.0):

        def fake_run(_cmd, *, _rc=bad_rc, **_kwargs):
            return SimpleNamespace(returncode=_rc, stdout=sha, stderr=b"")

        monkeypatch.setattr(ss.subprocess, "run", fake_run)
        try:
            ss.load_product_commit(repo)
        except ss.SiteSyncError:
            pass
        else:
            raise AssertionError(f"expected SiteSyncError for returncode={bad_rc!r}")

    # Also verify _site_deploy_name rejects non-int returncode when .git is a file.
    site = tmp_path / "wt"
    site.mkdir()
    (site / ".git").write_text("gitdir: /nonexistent\n", encoding="utf-8")
    for bad_rc in (False, 0.0):

        def fake_wt_run(_cmd, *, _rc=bad_rc, **_kwargs):
            return SimpleNamespace(returncode=_rc, stdout=b"worktree /srv/site-ex\0\0", stderr=b"")

        monkeypatch.setattr(ss.subprocess, "run", fake_wt_run)
        try:
            ss._site_deploy_name(site)
        except ss.SiteSyncError:
            pass
        else:
            raise AssertionError(f"expected SiteSyncError for worktree returncode={bad_rc!r}")


def test_exact_type_validators_reject_subclasses() -> None:
    class StrSub(str):
        pass

    class IntSub(int):
        pass

    assert not ss._is_exact_int(IntSub(1))
    assert not ss._is_exact_int(IntSub(1), 1)
    assert ss._is_exact_int(1, 1)

    subclass_calls = [
        lambda: ss._parse_mode(StrSub("apply")),
        lambda: ss._parse_bool_flag(StrSub("1")),
        lambda: ss._validate_metadata_str(StrSub("1.0.0"), label="version"),
        lambda: ss._validate_home_path(StrSub("/srv/home"), source="HOME"),
        lambda: ss._split_safe_relpath(StrSub("a/b"), label="rel"),
        lambda: ss._merge_assignments(dir_path=StrSub(""), mode="apply", force_generated=False, assignments=[]),
    ]
    for fn in subclass_calls:
        try:
            fn()
        except ss.SiteSyncError:
            pass
        else:
            raise AssertionError("expected SiteSyncError for subclass input")
