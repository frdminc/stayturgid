"""Focused tests for site-init (Site Contract v1 acceptance tests 1, 2, 6)."""

from __future__ import annotations

import configparser
import filecmp
import io
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.site_contract import site_init as si

TEMPLATES = ROOT / "control" / "site_contract" / "templates"

EXPECTED_RELATIVE = {
    ".gitignore",
    "README.md",
    "ansible.cfg",
    "docs/.gitkeep",
    "generated/stayturgid/.gitkeep",
    "inventory/group_vars/.gitkeep",
    "inventory/hosts.yml",
    "justfile",
    "registry/paths.yml",
    "registry/ports.yml",
    "secretspec.toml",
}


def _snapshot(path: Path) -> dict[str, bytes | None]:
    """Map relative posix paths → file bytes; directories as None."""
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


def _run_cli(args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "control.site_contract.site_init", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=full_env,
    )


def _run_api(
    *,
    sitename: str,
    dir_path: str | None = None,
    map_path: str | None = None,
    mode: str = "apply",
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = si.run_site_init(
        sitename=sitename,
        dir_path=dir_path,
        map_path=map_path,
        mode=mode,
        product_root=ROOT,
        env=env if env is not None else {},
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


# --- Acceptance test 1: dry-run, no writes ---------------------------------


def test_dry_run_empty_destination_lists_actions_and_writes_nothing(tmp_path: Path) -> None:
    dest = tmp_path / "site-example"
    assert not dest.exists()
    before_parent = _snapshot(tmp_path)

    code, stdout, stderr = _run_api(
        sitename="example",
        dir_path=str(dest),
        mode="dry-run",
    )
    assert code == si.EXIT_OK, stderr
    assert not dest.exists()
    assert _snapshot(tmp_path) == before_parent

    lines = [line for line in stdout.splitlines() if line.strip()]
    assert lines
    actions = {line.split(maxsplit=1)[0] for line in lines}
    assert actions == {"create"}
    listed = {line.split(maxsplit=1)[1] for line in lines}
    assert listed == EXPECTED_RELATIVE


def test_dry_run_via_cli_module(tmp_path: Path) -> None:
    dest = tmp_path / "empty-site"
    before = _snapshot(tmp_path)
    result = _run_cli(["--sitename", "example", "--dir", str(dest), "--mode", "dry-run"])
    assert result.returncode == 0, result.stderr
    assert "create" in result.stdout
    assert not dest.exists()
    assert _snapshot(tmp_path) == before


# --- Acceptance test 2: apply scaffold + second apply no-op ----------------


def test_apply_creates_section3_scaffold_and_second_apply_is_noop(tmp_path: Path) -> None:
    dest = tmp_path / "site-example"
    code, _stdout, stderr = _run_api(sitename="example", dir_path=str(dest), mode="apply")
    assert code == si.EXIT_OK, stderr

    actual = {p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()}
    assert actual == EXPECTED_RELATIVE

    # Structured files parse; registries are the complete derived seeds.
    ports = yaml.safe_load((dest / "registry/ports.yml").read_text(encoding="utf-8"))
    paths = yaml.safe_load((dest / "registry/paths.yml").read_text(encoding="utf-8"))
    assert ports["product"] == "stayturgid"
    claims = [claim for scope in ports["product_defaults"].values() for claim in scope]
    assert len(claims) >= 10
    assert all(claim.get("port") for claim in claims)
    assert paths["prefixes"]["stayturgid"]

    assert (dest / "registry/ports.yml").read_bytes() == (TEMPLATES / "registry/ports.yml").read_bytes()
    assert (dest / "registry/paths.yml").read_bytes() == (TEMPLATES / "registry/paths.yml").read_bytes()
    assert (dest / "inventory/hosts.yml").read_bytes() == (TEMPLATES / "inventory/hosts.yml").read_bytes()
    assert (dest / ".gitignore").read_bytes() == (TEMPLATES / ".gitignore").read_bytes()

    ansible_config = configparser.ConfigParser(interpolation=None)
    ansible_config.read_string((dest / "ansible.cfg").read_text(encoding="utf-8"))
    assert ansible_config["defaults"]["inventory"] == "inventory/hosts.yml"
    assert ansible_config["defaults"]["roles_path"] == f"{ROOT}/ansible/roles"

    secret_spec = tomllib.loads((dest / "secretspec.toml").read_text(encoding="utf-8"))
    assert secret_spec["project"]["name"] == "site-example"
    assert "OPENOBSERVE_ROOT_PASSWORD" in secret_spec["profiles"]["default"]

    readme = (dest / "README.md").read_text(encoding="utf-8")
    assert "site-example" in readme
    assert "generated/stayturgid/" in readme

    just_result = subprocess.run(
        ["just", "--summary", "--justfile", str(dest / "justfile")],
        check=False,
        capture_output=True,
        text=True,
    )
    assert just_result.returncode == 0, just_result.stderr

    after_first = _snapshot(dest)
    code2, _stdout2, stderr2 = _run_api(sitename="example", dir_path=str(dest), mode="apply")
    assert code2 == si.EXIT_OK, stderr2
    assert _snapshot(dest) == after_first

    code3, dry_out, dry_err = _run_api(sitename="example", dir_path=str(dest), mode="dry-run")
    assert code3 == si.EXIT_OK, dry_err
    dry_actions = {line.split(maxsplit=1)[0] for line in dry_out.splitlines() if line.strip()}
    assert dry_actions == {"skip"}


def test_apply_via_just_wrapper(tmp_path: Path) -> None:
    dest = tmp_path / "from-just"
    result = subprocess.run(
        [
            "just",
            "--justfile",
            str(ROOT / "justfile"),
            "--working-directory",
            str(ROOT),
            "site-init",
            "sitename=example",
            f"dir={dest}",
            "mode=apply",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert (dest / "registry/ports.yml").is_file()
    assert (dest / "inventory/hosts.yml").is_file()


def test_explicit_map_via_just_wrapper(tmp_path: Path) -> None:
    dest = tmp_path / "mapped-from-just"
    map_file = tmp_path / "site-map.yml"
    map_file.write_text(
        "contract_version: 1\npaths:\n  inventory: custom/inventory.yml\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            "just",
            "site-init",
            "sitename=example",
            f"dir={dest}",
            f"map={map_file}",
            "mode=apply",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert (dest / "custom/inventory.yml").is_file()
    assert not (dest / "inventory").exists()


def test_just_wrapper_dry_run_and_docs_exit_codes(tmp_path: Path) -> None:
    dest = tmp_path / "via-just"
    dry = subprocess.run(
        ["just", "site-init", "sitename=example", f"dir={dest}", "mode=dry-run"],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert dry.returncode == 0, dry.stderr
    assert "create" in dry.stdout
    assert not dest.exists()

    docs = subprocess.run(
        ["just", "site-init", "sitename=example", "mode=docs"],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert docs.returncode == 0, docs.stderr
    assert docs.stdout.lstrip().startswith("#")
    assert not dest.exists()


# --- Exit 2: conflicting user-owned file, no partial writes ----------------


def test_conflicting_user_file_exits_2_without_partial_writes(tmp_path: Path) -> None:
    dest = tmp_path / "site-conflict"
    code, _, stderr = _run_api(sitename="example", dir_path=str(dest), mode="apply")
    assert code == si.EXIT_OK, stderr

    conflict = dest / "README.md"
    conflict.write_text("# user edited this\n", encoding="utf-8")
    # Also leave a marker that must not be deleted and no new files from a half-write.
    marker = dest / "docs" / "operator-note.md"
    marker.write_text("keep me\n", encoding="utf-8")
    before = _snapshot(dest)

    code2, stdout, stderr2 = _run_api(sitename="example", dir_path=str(dest), mode="apply")
    assert code2 == si.EXIT_WOULD_OVERWRITE
    assert "README.md" in stderr2
    assert _snapshot(dest) == before
    assert marker.read_text(encoding="utf-8") == "keep me\n"
    assert conflict.read_text(encoding="utf-8") == "# user edited this\n"

    code3, dry_out, dry_err = _run_api(sitename="example", dir_path=str(dest), mode="dry-run")
    assert code3 == si.EXIT_WOULD_OVERWRITE
    assert any(line.startswith("overwrite") and "README.md" in line for line in dry_out.splitlines())
    assert "README.md" in dry_err
    assert _snapshot(dest) == before


# --- Exit 1: bad input / preconditions -------------------------------------


@pytest.mark.parametrize(
    "sitename",
    ["", "Example", "site-example", "has/slash", "has space", "-leading", "UPPER", "a_b"],
)
def test_bad_sitename_exits_1(sitename: str, tmp_path: Path) -> None:
    code, _, stderr = _run_api(sitename=sitename, dir_path=str(tmp_path / "x"), mode="dry-run")
    assert code == si.EXIT_PRECONDITION
    assert stderr.strip()
    assert "error:" in stderr.lower()


def test_empty_sitename_via_just_exits_1() -> None:
    result = subprocess.run(
        ["just", "--justfile", str(ROOT / "justfile"), "--working-directory", str(ROOT), "site-init"],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert result.returncode == 1
    assert "usage:" in result.stderr.lower() or "sitename" in result.stderr.lower()


def test_explicit_map_remaps_inventory_without_writing_default(tmp_path: Path) -> None:
    dest = tmp_path / "site-example"
    map_file = tmp_path / "custom-site-map.yml"
    map_file.write_text(
        "contract_version: 1\npaths:\n  inventory: ansible/inventories/home/hosts.yml\n",
        encoding="utf-8",
    )
    code, _, stderr = _run_api(
        sitename="example",
        dir_path=str(dest),
        map_path=str(map_file),
        mode="apply",
    )
    assert code == si.EXIT_OK, stderr
    mapped = dest / "ansible/inventories/home/hosts.yml"
    assert mapped.is_file()
    assert not (dest / "inventory/hosts.yml").exists()
    assert not (dest / "inventory").exists()
    config = configparser.ConfigParser(interpolation=None)
    config.read_string((dest / "ansible.cfg").read_text(encoding="utf-8"))
    assert config["defaults"]["inventory"] == "ansible/inventories/home/hosts.yml"


@pytest.mark.parametrize(
    ("map_text", "unknown_key"),
    [
        ("contract_version: 1\ntypo: true\n", "typo"),
        ("contract_version: 1\npaths:\n  unknown_path: elsewhere/hosts.yml\n", "unknown_path"),
        ("contract_version: 1\nserverapps:\n  unknown_app: {}\n", "unknown_app"),
        ("contract_version: 1\nserverapps:\n  caddy:\n    unknown_field: caddy.d\n", "unknown_field"),
    ],
)
def test_unknown_site_map_key_exits_1_naming_key(
    tmp_path: Path,
    map_text: str,
    unknown_key: str,
) -> None:
    map_file = tmp_path / "site-map.yml"
    map_file.write_text(map_text, encoding="utf-8")
    code, _, stderr = _run_api(
        sitename="example",
        dir_path=str(tmp_path / "site-example"),
        map_path=str(map_file),
        mode="dry-run",
    )
    assert code == si.EXIT_PRECONDITION
    assert unknown_key in stderr
    assert not (tmp_path / "site-example").exists()


def test_site_map_relative_escape_exits_1_without_writes(tmp_path: Path) -> None:
    dest = tmp_path / "site-example"
    map_file = tmp_path / "site-map.yml"
    map_file.write_text("contract_version: 1\npaths:\n  inventory: ../outside.yml\n", encoding="utf-8")
    code, _, stderr = _run_api(
        sitename="example",
        dir_path=str(dest),
        map_path=str(map_file),
        mode="apply",
    )
    assert code == si.EXIT_PRECONDITION
    assert "escapes" in stderr
    assert not dest.exists()


def test_site_map_rejects_contract_path_inside_generated_area(tmp_path: Path) -> None:
    dest = tmp_path / "site-example"
    map_file = tmp_path / "site-map.yml"
    map_file.write_text(
        "contract_version: 1\npaths:\n  inventory: generated/stayturgid/hosts.yml\n",
        encoding="utf-8",
    )
    code, _, stderr = _run_api(
        sitename="example",
        dir_path=str(dest),
        map_path=str(map_file),
        mode="apply",
    )
    assert code == si.EXIT_PRECONDITION
    assert "generated/stayturgid" in stderr
    assert not dest.exists()


def test_site_map_inventory_remap_colliding_with_group_vars_dir_exits_1(tmp_path: Path) -> None:
    """A remapped `inventory` path can collide with the *derived*
    `<inventory-parent>/group_vars/.gitkeep` scaffold path (one wants
    `group_vars` as a file, the other as a directory). The exact-string
    duplicate check misses this; build_plan() must still catch it before
    any writes happen (see FINAL-REVIEW finding)."""
    dest = tmp_path / "site-example"
    map_file = tmp_path / "site-map.yml"
    map_file.write_text("contract_version: 1\npaths:\n  inventory: group_vars\n", encoding="utf-8")
    code, _, stderr = _run_api(
        sitename="example",
        dir_path=str(dest),
        map_path=str(map_file),
        mode="dry-run",
    )
    assert code == si.EXIT_PRECONDITION
    assert "collide" in stderr.lower()
    assert not dest.exists()


def test_valid_serverapp_map_is_validation_only_in_c4(tmp_path: Path) -> None:
    dest = tmp_path / "site-example"
    map_file = tmp_path / "site-map.yml"
    map_file.write_text(
        "contract_version: 1\n"
        "serverapps:\n"
        "  caddy:\n"
        "    config: /opt/homebrew/etc/Caddyfile\n"
        "    fragment_dir: /opt/homebrew/etc/caddy.d\n"
        "    mode: inject\n",
        encoding="utf-8",
    )
    before = _snapshot(tmp_path)
    code, stdout, stderr = _run_api(
        sitename="example",
        dir_path=str(dest),
        map_path=str(map_file),
        mode="dry-run",
    )
    assert code == si.EXIT_OK, stderr
    assert "create" in stdout
    assert _snapshot(tmp_path) == before
    assert not dest.exists()


def test_invalid_serverapp_mode_exits_1(tmp_path: Path) -> None:
    map_file = tmp_path / "site-map.yml"
    map_file.write_text(
        "contract_version: 1\nserverapps:\n  caddy:\n    mode: typo\n",
        encoding="utf-8",
    )
    code, _, stderr = _run_api(
        sitename="example",
        dir_path=str(tmp_path / "site-example"),
        map_path=str(map_file),
        mode="dry-run",
    )
    assert code == si.EXIT_PRECONDITION
    assert "serverapps.caddy.mode" in stderr


def test_invalid_mode_exits_1(tmp_path: Path) -> None:
    code, _, stderr = _run_api(sitename="example", dir_path=str(tmp_path / "x"), mode="explode")
    assert code == si.EXIT_PRECONDITION
    assert "mode" in stderr.lower()


# --- Nested destination rejected before write ------------------------------


def test_destination_nested_in_product_rejected(tmp_path: Path) -> None:
    nested = ROOT / ".tmp-site-init-nested-test"
    try:
        if nested.exists():
            shutil.rmtree(nested)
        code, _, stderr = _run_api(sitename="example", dir_path=str(nested), mode="apply")
        assert code == si.EXIT_PRECONDITION
        assert "nested" in stderr.lower() or "product" in stderr.lower()
        assert not nested.exists()
    finally:
        if nested.exists():
            shutil.rmtree(nested)


def test_destination_equals_product_rejected() -> None:
    code, _, stderr = _run_api(sitename="example", dir_path=str(ROOT), mode="dry-run")
    assert code == si.EXIT_PRECONDITION


def test_destination_nested_via_case_insensitive_alias_rejected(tmp_path: Path) -> None:
    """ADR-005 nesting must not be bypassable on case-insensitive filesystems.

    Default macOS APFS resolves a differently-cased path to the exact same
    physical directory; a purely string-based relative_to() check misses
    that aliasing entirely (see FINAL-REVIEW finding). Skips itself on a
    genuinely case-sensitive filesystem where the alias doesn't apply.
    """
    aliased_root = ROOT.parent / ROOT.name.upper()
    try:
        same = aliased_root.exists() and os.path.samestat(aliased_root.stat(), ROOT.stat())
    except OSError:
        same = False
    if not same:
        pytest.skip("filesystem is case-sensitive; product-root alias does not apply here")
    nested = aliased_root / ".tmp-site-init-case-alias-test"
    try:
        code, _, stderr = _run_api(sitename="example", dir_path=str(nested), mode="dry-run")
        assert code == si.EXIT_PRECONDITION
        assert "nested" in stderr.lower() or "product" in stderr.lower()
        assert not nested.exists()
    finally:
        if nested.exists():
            shutil.rmtree(nested)
    assert "product" in stderr.lower()


def test_default_destination_under_ops_root(tmp_path: Path) -> None:
    code, stdout, stderr = _run_api(
        sitename="example",
        mode="dry-run",
        env={"OPS_ROOT": str(tmp_path)},
    )
    assert code == si.EXIT_OK, stderr
    # No dir= → plan targets OPS_ROOT/site-example; dry-run must not create it.
    assert not (tmp_path / "site-example").exists()
    plan = si.build_plan("example", env={"OPS_ROOT": str(tmp_path)}, product_root=ROOT)
    assert plan.destination == (tmp_path / "site-example").resolve()


def test_private_site_name_is_reserved() -> None:
    with pytest.raises(si.SiteInitError, match="reserved for the private companion"):
        si.validate_site_name("private")


def test_explicit_private_companion_destination_is_reserved(tmp_path: Path) -> None:
    with pytest.raises(si.SiteInitError, match="reserved for the private companion"):
        si.resolve_destination(
            "example",
            dir_path=str(tmp_path / "site-private"),
            env={"OPS_ROOT": str(tmp_path)},
            product_root=ROOT,
        )


def test_literal_private_destination_is_reserved_with_custom_companion(tmp_path: Path) -> None:
    with pytest.raises(si.SiteInitError, match="reserved for the private companion"):
        si.resolve_destination(
            "example",
            dir_path=str(tmp_path / "site-private"),
            env={
                "OPS_ROOT": str(tmp_path),
                "STAYTURGID_PRIVATE_DIR": str(tmp_path / "custom-private"),
            },
            product_root=ROOT,
        )


def test_tendcf_private_destination_is_reserved(tmp_path: Path) -> None:
    with pytest.raises(si.SiteInitError, match="reserved for the private companion"):
        si.resolve_destination(
            "example",
            dir_path=str(tmp_path / "tendcf-private-alice"),
            env={"TENDCF_OPS_ROOT": str(tmp_path)},
            product_root=ROOT,
        )


def test_explicit_dir_with_tendcf_ops_root_without_selector_succeeds(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    tendcf_ops.mkdir()
    dest = si.resolve_destination(
        "example",
        dir_path=str(tmp_path / "site-example"),
        env={"HOME": str(tmp_path), "TENDCF_OPS_ROOT": str(tendcf_ops)},
        product_root=ROOT,
    )
    assert dest == (tmp_path / "site-example").resolve()


def test_bare_sitename_under_tendcf_ops_root_targets_tendcf_public(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    tendcf_ops.mkdir()
    dest = si.resolve_destination(
        "example",
        env={"HOME": str(tmp_path), "TENDCF_OPS_ROOT": str(tendcf_ops)},
        product_root=ROOT,
    )
    assert dest == (tendcf_ops / "tendcf-public-example").resolve()


# --- Acceptance test 6: docs mode ------------------------------------------


def test_docs_mode_is_deterministic_markdown_without_site_identity(tmp_path: Path) -> None:
    before = _snapshot(tmp_path)
    code1, out1, err1 = _run_api(sitename="example", dir_path=str(tmp_path / "ignored"), mode="docs")
    code2, out2, err2 = _run_api(sitename="othername", dir_path=str(tmp_path / "also-ignored"), mode="docs")
    assert code1 == si.EXIT_OK, err1
    assert code2 == si.EXIT_OK, err2
    assert out1 == out2
    assert _snapshot(tmp_path) == before
    assert not (tmp_path / "ignored").exists()

    assert out1.lstrip().startswith("# ")
    assert "site-init" in out1.lower()
    assert "```" in out1
    assert "inventory/hosts.yml" in out1
    assert "registry/ports.yml" in out1
    assert "mode=docs" in out1 or "`docs`" in out1

    # Generic only — no private reference-site identity or operator home path.
    forbidden = [
        "djbclark",
        "site-djbclark",
        str(Path.home()),
        str(ROOT),
        "192.168.",
        "100.64.",
        "100.65.",
        "EXAMPLE-SERIAL-LIVE",
    ]
    lowered = out1.lower()
    for token in forbidden:
        assert token.lower() not in lowered, f"docs leaked {token!r}"

    # Allowed generic fixtures from the contract / topology docs.
    assert "example" in lowered
    assert "192.0.2." in out1 or "RFC 5737" in out1 or "rfc 5737" in lowered


def test_docs_mode_via_cli_no_writes(tmp_path: Path) -> None:
    before = _snapshot(tmp_path)
    result = _run_cli(["--sitename", "example", "--dir", str(tmp_path / "x"), "--mode", "docs"])
    assert result.returncode == 0, result.stderr
    assert result.stdout.lstrip().startswith("#")
    assert _snapshot(tmp_path) == before


# --- Exit codes via CLI for all three modes --------------------------------


def test_cli_exit_codes_matrix(tmp_path: Path) -> None:
    dest = tmp_path / "site-matrix"
    assert _run_cli(["--sitename", "example", "--dir", str(dest), "--mode", "dry-run"]).returncode == 0
    assert _run_cli(["--sitename", "example", "--dir", str(dest), "--mode", "docs"]).returncode == 0
    assert _run_cli(["--sitename", "example", "--dir", str(dest), "--mode", "apply"]).returncode == 0
    assert _run_cli(["--sitename", "example", "--dir", str(dest), "--mode", "apply"]).returncode == 0

    (dest / "ansible.cfg").write_text("broken\n", encoding="utf-8")
    conflict = _run_cli(["--sitename", "example", "--dir", str(dest), "--mode", "apply"])
    assert conflict.returncode == 2
    assert "ansible.cfg" in conflict.stderr

    bad = _run_cli(["--sitename", "NOT_VALID", "--dir", str(dest), "--mode", "dry-run"])
    assert bad.returncode == 1


def test_two_isolated_applies_are_byte_identical(tmp_path: Path) -> None:
    """Sanity: apply output matches a second isolated apply byte-for-byte."""
    a = tmp_path / "a"
    b = tmp_path / "b"
    assert _run_api(sitename="example", dir_path=str(a), mode="apply")[0] == 0
    assert _run_api(sitename="example", dir_path=str(b), mode="apply")[0] == 0
    assert _snapshot(a) == _snapshot(b)
    comparison = filecmp.dircmp(a, b)
    assert not comparison.left_only
    assert not comparison.right_only
    assert not comparison.diff_files


# --- Hardening: bounded reader, symlink/FIFO/TOCTOU guards, atomic writes ---


def test_read_regular_bytes_rejects_symlink_fifo_dir_and_oversize(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_bytes(b"ok")
    assert si._read_regular_bytes(real) == b"ok"

    live_link = tmp_path / "live-link"
    live_link.symlink_to(real)
    with pytest.raises(si.SiteInitError, match="symlink"):
        si._read_regular_bytes(live_link)

    dangling = tmp_path / "dangling-link"
    dangling.symlink_to(tmp_path / "missing")
    with pytest.raises(si.SiteInitError, match="cannot read|symlink"):
        si._read_regular_bytes(dangling)

    directory = tmp_path / "subdir"
    directory.mkdir()
    with pytest.raises(si.SiteInitError, match="directory|regular"):
        si._read_regular_bytes(directory)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)
        with pytest.raises(si.SiteInitError, match="regular"):
            si._read_regular_bytes(fifo)

    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 16)
    with pytest.raises(si.SiteInitError, match="exceeds"):
        si._read_regular_bytes(big, max_bytes=8)


def test_read_regular_bytes_closes_fd_when_fstat_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "data.txt"
    target.write_bytes(b"hello")
    target_fds: list[int] = []
    closed_target_fds: list[int] = []
    real_open = os.open
    real_fstat = os.fstat
    real_close = os.close

    def tracking_open(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if Path(os.fsdecode(path)) == target:
            target_fds.append(fd)
        return fd

    def tracking_close(fd: int) -> None:
        if fd in target_fds:
            closed_target_fds.append(fd)
        real_close(fd)

    def boom_fstat(fd: int) -> os.stat_result:
        if fd in target_fds:
            raise OSError("fstat boom")
        return real_fstat(fd)

    monkeypatch.setattr(si.os, "open", tracking_open)
    monkeypatch.setattr(si.os, "fstat", boom_fstat)
    monkeypatch.setattr(si.os, "close", tracking_close)
    with pytest.raises(si.SiteInitError, match="fstat boom"):
        si._read_regular_bytes(target)
    assert len(target_fds) == 1
    assert closed_target_fds == target_fds


def test_render_template_and_load_payload_refuse_symlinks(tmp_path: Path) -> None:
    real_j2 = tmp_path / "sample.j2"
    real_j2.write_text("{{ site_name }}\n", encoding="utf-8")
    link_j2 = tmp_path / "link.j2"
    link_j2.symlink_to(real_j2)
    with pytest.raises(si.SiteInitError, match="symlink"):
        si._render_template(link_j2, {"site_name": "example"})

    real_raw = tmp_path / "raw.yml"
    real_raw.write_bytes(b"a: 1\n")
    link_raw = tmp_path / "link.yml"
    link_raw.symlink_to(real_raw)
    with pytest.raises(si.SiteInitError, match="symlink"):
        si._load_payload(link_raw, {})


def test_docs_markdown_refuses_symlink_and_invalid_utf8(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    contract_real = tmp_path / "real.md"
    contract_real.write_text("# Contract\n", encoding="utf-8")
    contract_link = tmp_path / "SITE-CONTRACT.md"
    contract_link.symlink_to(contract_real)
    monkeypatch.setattr(si, "REPO_ROOT", tmp_path)
    with pytest.raises(si.SiteInitError, match="regular non-symlink"):
        si._docs_markdown()

    contract_link.unlink()
    contract_link.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(si.SiteInitError, match="valid UTF-8"):
        si._docs_markdown()


def test_build_plan_refuses_symlink_fifo_oversize_and_symlinked_subdir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")

    # Live symlink target
    dest_live = tmp_path / "dest-live"
    dest_live.mkdir()
    (dest_live / "README.md").symlink_to(outside)
    with pytest.raises(si.SiteInitError, match="symlink"):
        si.build_plan("example", dir_path=str(dest_live), product_root=ROOT, env={})

    # Dangling symlink target
    dest_dangling = tmp_path / "dest-dangling"
    dest_dangling.mkdir()
    (dest_dangling / "README.md").symlink_to(tmp_path / "missing-target")
    with pytest.raises(si.SiteInitError, match="symlink"):
        si.build_plan("example", dir_path=str(dest_dangling), product_root=ROOT, env={})

    # Symlinked intermediate directory inside destination (non-mapped docs/ hits build_plan directly)
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    dest_sub = tmp_path / "dest-sub"
    dest_sub.mkdir()
    (dest_sub / "docs").symlink_to(outside_dir)
    with pytest.raises(si.SiteInitError, match="symlink"):
        si.build_plan("example", dir_path=str(dest_sub), product_root=ROOT, env={})

    # Symlinked mapped inventory/ directory is also rejected (site-map escape check)
    dest_inv = tmp_path / "dest-inv"
    dest_inv.mkdir()
    (dest_inv / "inventory").symlink_to(outside_dir)
    with pytest.raises(si.SiteInitError, match="escapes|symlink"):
        si.build_plan("example", dir_path=str(dest_inv), product_root=ROOT, env={})

    # FIFO existing target
    if hasattr(os, "mkfifo"):
        dest_fifo = tmp_path / "dest-fifo"
        dest_fifo.mkdir()
        os.mkfifo(dest_fifo / "README.md")
        with pytest.raises(si.SiteInitError, match="regular"):
            si.build_plan("example", dir_path=str(dest_fifo), product_root=ROOT, env={})

    # Oversize existing target (via small cap)
    dest_big = tmp_path / "dest-big"
    dest_big.mkdir()
    (dest_big / "README.md").write_bytes(b"x" * 64)
    real_reader = si._read_regular_bytes

    def capped_reader(
        path: Path | str,
        *,
        max_bytes: int = 16,
        label: str = "file",
        dir_fd: int | None = None,
        display_path: Path | None = None,
    ) -> bytes:
        effective = 16 if label == "destination file" else max_bytes
        return real_reader(path, max_bytes=effective, label=label, dir_fd=dir_fd, display_path=display_path)

    monkeypatch.setattr(si, "_read_regular_bytes", capped_reader)
    with pytest.raises(si.SiteInitError, match="exceeds"):
        si.build_plan("example", dir_path=str(dest_big), product_root=ROOT, env={})


def test_apply_plan_refuses_symlinked_ancestors_and_parent_before_mkdir(tmp_path: Path) -> None:
    real_root = tmp_path / "real-root"
    real_root.mkdir()
    link_root = tmp_path / "link-root"
    link_root.symlink_to(real_root)

    # Symlinked ancestor on plan.destination
    dest_under_link = link_root / "new-site"
    plan = si.InitPlan(
        site_name="example",
        destination=dest_under_link,
        product_root=ROOT,
        files=(si.PlannedFile(relative_path="docs/.gitkeep", content=b"\n", action="create"),),
    )
    with pytest.raises(si.SiteInitError, match="symlink"):
        si.apply_plan(plan)
    assert not (real_root / "new-site").exists()

    # Symlinked destination leaf
    link_dest = tmp_path / "link-dest"
    link_dest.symlink_to(real_root)
    plan_leaf = si.InitPlan(
        site_name="example",
        destination=link_dest,
        product_root=ROOT,
        files=(si.PlannedFile(relative_path="README.md", content=b"hi\n", action="create"),),
    )
    with pytest.raises(si.SiteInitError, match="symlink"):
        si.apply_plan(plan_leaf)
    assert not (real_root / "README.md").exists()

    # Symlinked intermediate parent directory
    dest = tmp_path / "site-parent-link"
    dest.mkdir()
    (dest / "inventory").symlink_to(real_root)
    plan_parent = si.InitPlan(
        site_name="example",
        destination=dest,
        product_root=ROOT,
        files=(si.PlannedFile(relative_path="inventory/group_vars/.gitkeep", content=b"\n", action="create"),),
    )
    with pytest.raises(si.SiteInitError, match="symlink"):
        si.apply_plan(plan_parent)
    assert not (real_root / "group_vars").exists()


def test_apply_plan_toctou_guards(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("untouched\n", encoding="utf-8")

    # Target turned into symlink after build_plan()
    dest_sym = tmp_path / "toctou-sym"
    plan_sym = si.build_plan("example", dir_path=str(dest_sym), product_root=ROOT, env={})
    dest_sym.mkdir()
    (dest_sym / "README.md").symlink_to(outside)
    with pytest.raises(si.SiteInitError, match="symlink"):
        si.apply_plan(plan_sym)
    assert outside.read_text(encoding="utf-8") == "untouched\n"
    assert not (dest_sym / "ansible.cfg").exists()

    # Target turned into directory after build_plan()
    dest_dir = tmp_path / "toctou-dir"
    plan_dir = si.build_plan("example", dir_path=str(dest_dir), product_root=ROOT, env={})
    (dest_dir / "README.md").mkdir(parents=True)
    with pytest.raises(si.SiteInitError, match="directory"):
        si.apply_plan(plan_dir)
    assert not (dest_dir / "ansible.cfg").exists()

    # Create target materialized with user content after build_plan()
    dest_user = tmp_path / "toctou-user"
    plan_user = si.build_plan("example", dir_path=str(dest_user), product_root=ROOT, env={})
    dest_user.mkdir()
    (dest_user / "README.md").write_text("operator-owned\n", encoding="utf-8")
    with pytest.raises(si.SiteInitError) as exc_info:
        si.apply_plan(plan_user)
    assert exc_info.value.exit_code == si.EXIT_WOULD_OVERWRITE
    assert (dest_user / "README.md").read_text(encoding="utf-8") == "operator-owned\n"
    assert not (dest_user / "ansible.cfg").exists()

    # Skip target modified after build_plan()
    dest_skip = tmp_path / "toctou-skip"
    assert _run_api(sitename="example", dir_path=str(dest_skip), mode="apply")[0] == si.EXIT_OK
    plan_skip = si.build_plan("example", dir_path=str(dest_skip), product_root=ROOT, env={})
    (dest_skip / "README.md").write_text("modified-after-plan\n", encoding="utf-8")
    with pytest.raises(si.SiteInitError) as skip_exc:
        si.apply_plan(plan_skip)
    assert skip_exc.value.exit_code == si.EXIT_WOULD_OVERWRITE
    assert (dest_skip / "README.md").read_text(encoding="utf-8") == "modified-after-plan\n"


def test_apply_plan_atomic_write_fsync_replace_and_base_exception_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "atomic-dest"
    dest.mkdir()
    fsync_calls: list[int] = []
    replace_calls: list[tuple[int | None, int | None]] = []
    real_fsync = os.fsync
    real_replace = os.replace

    def tracking_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        real_fsync(fd)

    def tracking_replace(
        src: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        dst: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        replace_calls.append((src_dir_fd, dst_dir_fd))
        real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(si.os, "fsync", tracking_fsync)
    monkeypatch.setattr(si.os, "replace", tracking_replace)

    plan = si.InitPlan(
        site_name="example",
        destination=dest,
        product_root=ROOT,
        files=(si.PlannedFile(relative_path="README.md", content=b"atomic\n", action="create"),),
    )
    si.apply_plan(plan)
    assert (dest / "README.md").read_bytes() == b"atomic\n"
    assert len(fsync_calls) == 2
    assert len(replace_calls) == 1
    assert replace_calls[0][0] is not None
    assert replace_calls[0][0] == replace_calls[0][1]
    assert list(dest.iterdir()) == [dest / "README.md"]

    # BaseException during os.replace cleans up temp file via dir_fd
    def interrupt_replace(
        _src: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        _dst: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        raise KeyboardInterrupt("boom")

    monkeypatch.setattr(si.os, "replace", interrupt_replace)
    plan2 = si.InitPlan(
        site_name="example",
        destination=dest,
        product_root=ROOT,
        files=(si.PlannedFile(relative_path="second.txt", content=b"data\n", action="create"),),
    )
    with pytest.raises(KeyboardInterrupt):
        si.apply_plan(plan2)
    assert not (dest / "second.txt").exists()
    assert list(dest.iterdir()) == [dest / "README.md"]

    # Concurrent user file materializing between fsync and replace leaves user file and cleans temp
    user_target = dest / "third.txt"

    def race_fsync(fd: int) -> None:
        real_fsync(fd)
        if not user_target.exists():
            user_target.write_text("concurrent-user\n", encoding="utf-8")

    monkeypatch.setattr(si.os, "fsync", race_fsync)
    monkeypatch.setattr(si.os, "replace", real_replace)
    plan3 = si.InitPlan(
        site_name="example",
        destination=dest,
        product_root=ROOT,
        files=(si.PlannedFile(relative_path="third.txt", content=b"scaffold\n", action="create"),),
    )
    with pytest.raises(si.SiteInitError) as race_exc:
        si.apply_plan(plan3)
    assert race_exc.value.exit_code == si.EXIT_WOULD_OVERWRITE
    assert user_target.read_text(encoding="utf-8") == "concurrent-user\n"
    assert sorted(p.name for p in dest.iterdir()) == ["README.md", "third.txt"]


@pytest.mark.parametrize(
    "bad_value",
    ["example\x00", "example\n", "example\x1b[31m", "example\u200b", "example\ud800", "example\u2028", "example\u2029"],
)
def test_input_validation_rejects_nul_and_unsafe_unicode(bad_value: str, tmp_path: Path) -> None:
    with pytest.raises(si.SiteInitError):
        si.validate_site_name(bad_value)
    with pytest.raises(si.SiteInitError):
        si.resolve_destination("example", dir_path=bad_value, product_root=ROOT, env={})
    with pytest.raises(si.SiteInitError):
        si.build_plan("example", dir_path=str(tmp_path / "dest"), map_path=bad_value, product_root=ROOT, env={})
    with pytest.raises(si.SiteInitError):
        si._validate_relative_path(bad_value)
    with pytest.raises(si.SiteInitError):
        si._merge_assignments(sitename="example", dir_path="", map_path="", mode="dry-run", assignments=[bad_value])


@pytest.mark.parametrize("bad_rel", ["", ".", "./a", "a//b", "a/", "/abs/path", "../escape", "a/../b", "a\\b"])
def test_validate_relative_path_rejects_traversal_and_absolute(bad_rel: str) -> None:
    with pytest.raises(si.SiteInitError):
        si._validate_relative_path(bad_rel)


def test_traversal_symlink_dir_and_symlink_loop_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(si.SiteInitError, match="traversal|\\.\\."):
        si.resolve_destination("example", dir_path="relative/../escape", product_root=ROOT, env={})
    with pytest.raises(si.SiteInitError, match="traversal|\\.\\."):
        si.build_plan("example", dir_path=str(tmp_path / "dest"), map_path="dir/../map.yml", product_root=ROOT, env={})
    with pytest.raises(si.SiteInitError, match="traversal|\\.\\."):
        si._merge_assignments(
            sitename="example",
            dir_path="",
            map_path="",
            mode="dry-run",
            assignments=["dir=a/../b"],
        )

    real_dir = tmp_path / "real-site"
    real_dir.mkdir()
    link_dir = tmp_path / "link-site"
    link_dir.symlink_to(real_dir)
    with pytest.raises(si.SiteInitError, match="symlink"):
        si.resolve_destination("example", dir_path=str(link_dir), product_root=ROOT, env={})

    def loop_resolve(self: Path, strict: bool = False) -> Path:
        raise RuntimeError("Symlink loop from test")

    monkeypatch.setattr(Path, "resolve", loop_resolve)
    with pytest.raises(si.SiteInitError, match="Symlink loop"):
        si.resolve_destination("example", dir_path=str(tmp_path / "loop"), product_root=ROOT, env={})


def test_main_sanitizes_ansi_and_handles_interrupt_and_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def ansi_error(**_kwargs: object) -> int:
        raise si.SiteInitError("\x1b]0;title\x07\x1b]1;st\x1b\\\x1b[31mboom\x1b[0m\u202e\ud800\u2028\u2029\x00\n")

    monkeypatch.setattr(si, "run_site_init", ansi_error)
    assert si.main(["--sitename", "example", "--mode", "dry-run"]) == si.EXIT_PRECONDITION
    captured = capsys.readouterr()
    assert captured.err == "error: boom\n"

    def interrupt(**_kwargs: object) -> int:
        raise KeyboardInterrupt()

    monkeypatch.setattr(si, "run_site_init", interrupt)
    assert si.main(["--sitename", "example", "--mode", "dry-run"]) == 130
    assert "interrupted" in capsys.readouterr().err

    for exc in (OSError("\x1b[33mio\x1b[0m"), ValueError("bad"), OverflowError("huge"), RecursionError("deep")):

        def raise_exc(error: BaseException = exc, **_kwargs: object) -> int:
            raise error

        monkeypatch.setattr(si, "run_site_init", raise_exc)
        assert si.main(["--sitename", "example", "--mode", "dry-run"]) == si.EXIT_PRECONDITION
        err_out = capsys.readouterr().err
        assert "\x1b" not in err_out
        assert err_out.startswith("error: ")
