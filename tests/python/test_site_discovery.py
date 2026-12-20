"""Shared site-discovery contract tests for issue #48."""

from __future__ import annotations

import io
import os
import stat
import sys
from pathlib import Path
from typing import cast

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.landing import discover as landing_discover
from control.lib import site_discovery as sd


def _site(ops: Path, name: str, *, ansible: bool = False) -> Path:
    path = ops / name
    path.mkdir(parents=True)
    if ansible:
        (path / "ansible.cfg").write_text("[defaults]\ninventory=inventory/hosts.yml\n", encoding="utf-8")
    return path


def test_missing_private_companion_is_created_owner_only(tmp_path: Path) -> None:
    ops = tmp_path / "ops"

    path = sd.ensure_private_companion({"OPS_ROOT": str(ops)})

    assert path == ops / "site-private"
    assert path.is_dir()
    assert stat.S_IMODE(path.stat().st_mode) == 0o700


def test_private_companion_path_is_configurable_and_excluded(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    site = _site(ops, "site-example")
    private = _site(ops, "site-notes")
    env = {
        "OPS_ROOT": str(ops),
        "STAYTURGID_PRIVATE_DIR": "site-notes",
    }

    selection = sd.resolve_site_selection(env)

    assert selection.path == site
    assert private.is_dir()


def test_literal_site_private_is_excluded_even_with_ansible_config(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    _site(ops, "site-private", ansible=True)
    site = _site(ops, "site-example", ansible=True)

    selection = sd.resolve_site_selection({"OPS_ROOT": str(ops)}, require_ansible_config=True)

    assert selection.path == site
    assert selection.source == "site-* discovery"


@pytest.mark.parametrize("as_symlink", [False, True])
def test_mysite_wins_over_site_glob(tmp_path: Path, as_symlink: bool) -> None:
    ops = tmp_path / "ops"
    selected = _site(ops, "chosen", ansible=True)
    _site(ops, "site-other", ansible=True)
    mysite = ops / ".mysite"
    if as_symlink:
        mysite.symlink_to(selected, target_is_directory=True)
    else:
        mysite.mkdir()
        (mysite / "ansible.cfg").write_text("[defaults]\n", encoding="utf-8")
        selected = mysite

    selection = sd.resolve_site_selection({"OPS_ROOT": str(ops)}, require_ansible_config=True)

    assert selection.path == selected.resolve()
    assert selection.source == "OPS_ROOT/.mysite"


def test_mysite_cannot_select_private_companion(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    private = _site(ops, "site-private")
    (ops / ".mysite").symlink_to(private, target_is_directory=True)

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for the private companion"):
        sd.resolve_site_selection({"OPS_ROOT": str(ops)})


def test_broken_mysite_fails_with_actionable_error(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    ops.mkdir()
    (ops / ".mysite").symlink_to(ops / "missing", target_is_directory=True)
    _site(ops, "site-example")

    with pytest.raises(sd.SiteDiscoveryError, match="Fix or remove .mysite"):
        sd.resolve_site_selection({"OPS_ROOT": str(ops)})


def test_zero_sites_still_bootstraps_private_companion(tmp_path: Path) -> None:
    ops = tmp_path / "ops"

    with pytest.raises(sd.SiteDiscoveryError, match="No site overlay found"):
        sd.resolve_site_selection({"OPS_ROOT": str(ops)})

    assert (ops / "site-private").is_dir()


def test_announcement_names_path_and_source(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = _site(tmp_path / "ops", "site-example")
    selection = sd.SiteSelection(path=site, source="site-* discovery")

    sd.announce_site_selection(selection, command="test-command")

    error = capsys.readouterr().err
    assert f"test-command: site directory {site}" in error
    assert "source: site-* discovery" in error


def test_landing_resolver_honors_explicit_site_before_mysite(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    explicit = _site(ops, "explicit")
    _site(ops, ".mysite")

    selection = landing_discover._resolve_site(
        {
            "OPS_ROOT": str(ops),
            "STAYTURGID_SITE_DIR": str(explicit),
        }
    )

    assert selection.path == explicit
    assert selection.source == "STAYTURGID_SITE_DIR"


def test_landing_resolver_rejects_missing_explicit_ansible_config(tmp_path: Path) -> None:
    with pytest.raises(sd.SiteDiscoveryError, match="ANSIBLE_CONFIG points to a missing file"):
        landing_discover._resolve_site(
            {
                "OPS_ROOT": str(tmp_path / "ops"),
                "ANSIBLE_CONFIG": str(tmp_path / "missing.cfg"),
            }
        )


@pytest.mark.parametrize(
    ("name", "reserved"),
    [
        ("site-private", True),
        ("site-private-", True),
        ("site-private-dann", True),
        ("site-public-a", False),
        ("site-a", False),
        ("site-privately", False),
    ],
)
def test_reserved_private_name_predicate(name: str, reserved: bool) -> None:
    assert sd.is_reserved_private_name(name) is reserved


@pytest.mark.parametrize("private_name", ["site-private-dann", "site-private-"])
def test_prefixed_private_companion_is_excluded(tmp_path: Path, private_name: str) -> None:
    ops = tmp_path / "ops"
    _site(ops, private_name, ansible=True)
    site = _site(ops, "site-public-a", ansible=True)

    selection = sd.resolve_site_selection({"OPS_ROOT": str(ops)}, require_ansible_config=True)

    assert selection.path == site


@pytest.mark.parametrize("private_name", ["site-private-y", "site-private-"])
def test_only_prefixed_private_companion_finds_no_overlay(tmp_path: Path, private_name: str) -> None:
    ops = tmp_path / "ops"
    _site(ops, private_name)

    with pytest.raises(sd.SiteDiscoveryError, match="No site overlay found") as error:
        sd.resolve_site_selection({"OPS_ROOT": str(ops)})

    assert "site-private* is reserved for private companions" in str(error.value)
    assert "site-public-<operator>" in str(error.value)
    assert "ANSIBLE_CONFIG, STAYTURGID_SITE_DIR, or OPS_ROOT/.mysite" in str(error.value)


@pytest.mark.parametrize("via_alias", [False, True])
def test_mysite_cannot_select_prefixed_private_companion(tmp_path: Path, via_alias: bool) -> None:
    ops = tmp_path / "ops"
    private = _site(ops, "site-private-y")
    selected = private
    if via_alias:
        selected = ops / "site-foo"
        selected.symlink_to(private, target_is_directory=True)
    (ops / ".mysite").symlink_to(selected, target_is_directory=True)

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for private companions"):
        sd.resolve_site_selection({"OPS_ROOT": str(ops)})


def test_alias_to_prefixed_private_companion_is_excluded(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    private = _site(ops, "site-private-y")
    (ops / "site-foo").symlink_to(private, target_is_directory=True)
    site = _site(ops, "site-public-a")

    selection = sd.resolve_site_selection({"OPS_ROOT": str(ops)})

    assert selection.path == site


def test_reserved_alias_to_public_overlay_is_excluded(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    site = _site(ops, "site-public-a")
    (ops / "site-private-alias").symlink_to(site, target_is_directory=True)

    selection = sd.resolve_site_selection({"OPS_ROOT": str(ops)})

    assert selection.path == site


def test_public_and_legacy_overlays_remain_ambiguous(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    public = _site(ops, "site-public-a")
    legacy = _site(ops, "site-a")

    with pytest.raises(sd.SiteDiscoveryError, match="Ambiguous site overlay") as error:
        sd.resolve_site_selection({"OPS_ROOT": str(ops)})

    assert str(public) in str(error.value)
    assert str(legacy) in str(error.value)
    assert "site-private* is reserved for private companions" in str(error.value)
    assert "site-public-<operator>" in str(error.value)
    assert "ANSIBLE_CONFIG, STAYTURGID_SITE_DIR, or OPS_ROOT/.mysite" in str(error.value)


@pytest.mark.parametrize("configured_name", ["site-z", "site-private-a", "site-private-b"])
def test_two_private_companions_and_configured_path_are_excluded(tmp_path: Path, configured_name: str) -> None:
    ops = tmp_path / "ops"
    _site(ops, "site-private-a")
    _site(ops, "site-private-b")
    if configured_name == "site-z":
        _site(ops, configured_name)
    site = _site(ops, "site-public-a")

    selection = sd.resolve_site_selection({"OPS_ROOT": str(ops), "STAYTURGID_PRIVATE_DIR": configured_name})

    assert selection.path == site


def test_explicit_alias_to_prefixed_private_companion_is_rejected(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    private = _site(ops, "site-private-y")
    alias = ops / "site-foo"
    alias.symlink_to(private, target_is_directory=True)

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for private companions"):
        sd.reject_private_companion_overlay(alias, {"OPS_ROOT": str(ops)})


def test_explicit_configured_private_companion_is_rejected(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    private = _site(ops, "site-z")

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for the private companion"):
        sd.reject_private_companion_overlay(private, {"OPS_ROOT": str(ops), "STAYTURGID_PRIVATE_DIR": "site-z"})


# ---------------------------------------------------------------------------
# Stage 0 dual-read (frdminc/tendcf#98): ~/tendcf-ops + deterministic pairing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "reserved"),
    [
        ("tendcf-private", True),
        ("tendcf-private-", True),
        ("tendcf-private-alice", True),
        ("tendcf-public-alice", False),
        ("tendcf-privately", False),
    ],
)
def test_tendcf_reserved_private_names(name: str, reserved: bool) -> None:
    assert sd.is_reserved_private_name(name) is reserved


@pytest.mark.parametrize(
    "bad_slug",
    [
        "",
        "Alice",
        "alice_lab",
        "-alice",
        "alice-",
        "alice--lab",
        "alice-wt",
        "../alice",
        "alice\n",
        "a" * 65,
    ],
)
def test_validate_site_slug_rejects_invalid_values(bad_slug: str) -> None:
    with pytest.raises(sd.SiteDiscoveryError):
        sd.validate_site_slug(bad_slug)


def test_tendcf_ops_root_with_tendcf_site_resolves_deterministic_pair(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    pub = _site(tendcf_ops, "tendcf-public-alice", ansible=True)
    _site(tendcf_ops, "tendcf-public-bob", ansible=True)
    priv = _site(tendcf_ops, "tendcf-private-alice")

    selection = sd.resolve_site_selection(
        {"TENDCF_OPS_ROOT": str(tendcf_ops), "TENDCF_SITE": "alice"},
        require_ansible_config=True,
    )

    assert selection.path == pub.resolve()
    assert selection.source == "TENDCF_SITE"
    assert selection.slug == "alice"
    assert selection.private_dir == priv.resolve()
    assert not (tendcf_ops / "site-private").exists()


def test_tendcf_ops_root_creates_paired_private_never_legacy_site_private(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    pub = _site(tendcf_ops, "tendcf-public-alice-lab", ansible=True)

    selection = sd.resolve_site_selection(
        {"TENDCF_OPS_ROOT": str(tendcf_ops), "TENDCF_SITE": "alice-lab"},
        require_ansible_config=True,
    )

    expected_priv = (tendcf_ops / "tendcf-private-alice-lab").resolve()
    assert selection.path == pub.resolve()
    assert selection.private_dir == expected_priv
    assert expected_priv.is_dir()
    assert stat.S_IMODE(expected_priv.stat().st_mode) == 0o700
    assert not (tendcf_ops / "site-private").exists()


def test_tendcf_active_site_file_via_xdg_and_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    tendcf_ops = home / "tendcf-ops"
    pub = _site(tendcf_ops, "tendcf-public-alice", ansible=True)
    priv = _site(tendcf_ops, "tendcf-private-alice")
    xdg = tmp_path / "xdg"
    cfg = xdg / "tendcf" / "active-site"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("# comment\n\n  alice  \n", encoding="utf-8")

    selection = sd.resolve_site_selection(
        {"HOME": str(home), "XDG_CONFIG_HOME": str(xdg)},
        require_ansible_config=True,
    )

    assert selection.path == pub.resolve()
    assert selection.slug == "alice"
    assert selection.private_dir == priv.resolve()
    assert "active-site" in selection.source


def test_relative_xdg_config_home_falls_back_to_home_dot_config(tmp_path: Path) -> None:
    home = tmp_path / "home"
    tendcf_ops = home / "tendcf-ops"
    pub = _site(tendcf_ops, "tendcf-public-alice", ansible=True)
    cfg = home / ".config" / "tendcf" / "active-site"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("alice\n", encoding="utf-8")

    selection = sd.resolve_site_selection(
        {"HOME": str(home), "XDG_CONFIG_HOME": "relative/config"},
        require_ansible_config=True,
    )

    assert selection.path == pub.resolve()
    assert selection.slug == "alice"


def test_tendcf_ops_never_globs_sole_directory_without_selector(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    _site(tendcf_ops, "tendcf-public-alice", ansible=True)

    with pytest.raises(sd.SiteDiscoveryError, match="never globs a sole directory"):
        sd.resolve_site_selection({"TENDCF_OPS_ROOT": str(tendcf_ops)}, require_ansible_config=True)

    assert not (tendcf_ops / "site-private").exists()


def test_default_tendcf_ops_without_selector_fails_closed_even_if_legacy_ops_exists(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _site(home / "tendcf-ops", "tendcf-public-alice", ansible=True)
    _site(home / "ops", "site-public-alice", ansible=True)

    with pytest.raises(sd.SiteDiscoveryError, match="never globs a sole directory"):
        sd.resolve_site_selection({"HOME": str(home)}, require_ansible_config=True)


def test_explicit_legacy_ops_root_is_isolated_from_host_active_site(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cfg = home / ".config" / "tendcf" / "active-site"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("corrupt invalid slug!!!\n", encoding="utf-8")
    legacy_ops = tmp_path / "legacy-ops"
    site = _site(legacy_ops, "site-public-example", ansible=True)

    selection = sd.resolve_site_selection(
        {"HOME": str(home), "OPS_ROOT": str(legacy_ops)},
        require_ansible_config=True,
    )

    assert selection.path == site.resolve()
    assert selection.source == "site-* discovery"


def test_active_site_file_rejects_symlink_multiline_and_bare_cr(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _site(home / "tendcf-ops", "tendcf-public-alice", ansible=True)
    cfg = home / ".config" / "tendcf" / "active-site"
    cfg.parent.mkdir(parents=True)

    target = tmp_path / "real-active-site"
    target.write_text("alice\n", encoding="utf-8")
    cfg.symlink_to(target)
    with pytest.raises(sd.SiteDiscoveryError, match="must not be a symlink"):
        sd.resolve_site_selection({"HOME": str(home)})

    cfg.unlink()
    cfg.write_text("alice\nbob\n", encoding="utf-8")
    with pytest.raises(sd.SiteDiscoveryError, match="ambiguous"):
        sd.resolve_site_selection({"HOME": str(home)})

    cfg.write_bytes(b"alice\rbob")
    with pytest.raises(sd.SiteDiscoveryError, match="bare CR"):
        sd.resolve_site_selection({"HOME": str(home)})


def test_tendcf_ops_rejects_symlinked_public_or_private_repo(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    tendcf_ops.mkdir()
    real_pub = _site(tmp_path / "elsewhere", "real-pub", ansible=True)
    (tendcf_ops / "tendcf-public-alice").symlink_to(real_pub, target_is_directory=True)

    with pytest.raises(sd.SiteDiscoveryError, match="must not be a symlink"):
        sd.resolve_site_selection({"TENDCF_OPS_ROOT": str(tendcf_ops), "TENDCF_SITE": "alice"})

    (tendcf_ops / "tendcf-public-alice").unlink()
    _site(tendcf_ops, "tendcf-public-alice", ansible=True)
    real_priv = _site(tmp_path / "elsewhere", "real-priv")
    (tendcf_ops / "tendcf-private-alice").symlink_to(real_priv, target_is_directory=True)

    with pytest.raises(sd.SiteDiscoveryError, match="must not be a symlink"):
        sd.resolve_site_selection({"TENDCF_OPS_ROOT": str(tendcf_ops), "TENDCF_SITE": "alice"})


def test_tendcf_ops_rejects_cross_site_private_dir_drift(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    _site(tendcf_ops, "tendcf-public-alice", ansible=True)
    _site(tendcf_ops, "tendcf-private-alice")
    bob_priv = _site(tendcf_ops, "tendcf-private-bob")

    with pytest.raises(sd.SiteDiscoveryError, match="Cross-site pairing mismatch"):
        sd.resolve_site_selection(
            {
                "TENDCF_OPS_ROOT": str(tendcf_ops),
                "TENDCF_SITE": "alice",
                "STAYTURGID_PRIVATE_DIR": str(bob_priv),
            }
        )


def test_tendcf_private_rejected_as_explicit_overlay(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    priv = _site(tendcf_ops, "tendcf-private-alice", ansible=True)

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for the private companion"):
        sd.reject_private_companion_overlay(priv, {"TENDCF_OPS_ROOT": str(tendcf_ops)})


def test_stage0_tendcf_site_under_legacy_ops_pairs_site_public_and_private(tmp_path: Path) -> None:
    home = tmp_path / "home"
    ops = home / "ops"
    pub = _site(ops, "site-public-alice", ansible=True)
    priv = _site(ops, "site-private-alice")
    _site(ops, "site-public-bob", ansible=True)

    selection = sd.resolve_site_selection(
        {"HOME": str(home), "TENDCF_SITE": "alice"},
        require_ansible_config=True,
    )

    assert selection.path == pub.resolve()
    assert selection.slug == "alice"
    assert selection.private_dir == priv.resolve()


def test_stage2_bridge_symlink_in_legacy_ops_deduplicates_without_ambiguity(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    real = _site(ops, "tendcf-public-alice", ansible=True)
    _site(ops, "tendcf-private-alice")
    (ops / "site-public-alice").symlink_to(real, target_is_directory=True)
    (ops / "tendcf-public-alice-wt").mkdir()

    selection = sd.resolve_site_selection({"OPS_ROOT": str(ops)}, require_ansible_config=True)

    assert selection.path == real.resolve()
    assert selection.slug == "alice"
    assert selection.private_dir == (ops / "tendcf-private-alice").resolve()


def test_tendcf_ops_root_empty_or_relative_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(sd.SiteDiscoveryError, match="TENDCF_OPS_ROOT"):
        sd.resolve_site_selection({"TENDCF_OPS_ROOT": ""})
    with pytest.raises(sd.SiteDiscoveryError, match="TENDCF_OPS_ROOT"):
        sd.resolve_site_selection({"TENDCF_OPS_ROOT": "relative/tendcf-ops"})
    with pytest.raises(sd.SiteDiscoveryError, match="TENDCF_OPS_ROOT"):
        sd.resolve_site_selection({"TENDCF_OPS_ROOT": str(tmp_path / ".." / "escape")})
    with pytest.raises(sd.SiteDiscoveryError, match="whitespace"):
        sd.resolve_site_selection({"TENDCF_OPS_ROOT": f"{tmp_path / 'tendcf-ops'}\n"})


# --- Adversary R1 regression tests (HIGH-1..5, MEDIUM-1..2, LOW-1) ----------


def test_high1_partial_rename_in_legacy_ops_does_not_self_brick(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    pub = _site(ops, "tendcf-public-alice", ansible=True)
    priv = _site(ops, "site-private-alice")
    env = {"OPS_ROOT": str(ops), "TENDCF_SITE": "alice"}

    first = sd.resolve_site_selection(env, require_ansible_config=True)
    second = sd.resolve_site_selection(env, require_ansible_config=True)

    assert first.path == pub.resolve()
    assert first.private_dir == priv.resolve()
    assert second == first
    assert not (ops / "tendcf-private-alice").exists()


def test_high1_stage2_bridge_symlink_on_private_companion_works_in_legacy_ops(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    pub = _site(ops, "tendcf-public-alice", ansible=True)
    real_priv = _site(ops, "site-private-alice")
    (ops / "tendcf-private-alice").symlink_to(real_priv, target_is_directory=True)
    env = {"OPS_ROOT": str(ops), "TENDCF_SITE": "alice"}

    selection = sd.resolve_site_selection(env, require_ansible_config=True)

    assert selection.path == pub.resolve()
    assert selection.private_dir == real_priv.resolve()


def test_high2_legacy_ops_tendcf_site_rejects_symlinked_private_overlay(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    priv = _site(ops, "site-private-alice", ansible=True)
    (ops / "site-public-alice").symlink_to(priv, target_is_directory=True)

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for the private companion"):
        sd.resolve_site_selection({"OPS_ROOT": str(ops), "TENDCF_SITE": "alice"}, require_ansible_config=True)


@pytest.mark.parametrize("name", ["Site-Private", "SITE-PRIVATE-ALICE", "Tendcf-Private", "TENDCF-PRIVATE-ALICE"])
def test_high3_reserved_private_names_are_case_insensitive(name: str) -> None:
    assert sd.is_reserved_private_name(name) is True


def test_high3_reserved_private_symlink_name_rejected_before_resolve(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    real_site = _site(tmp_path / "elsewhere", "real-site", ansible=True)
    ops.mkdir()
    reserved_link = ops / "tendcf-private-alice"
    reserved_link.symlink_to(real_site, target_is_directory=True)

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for the private companion"):
        sd.reject_private_companion_overlay(reserved_link, {"OPS_ROOT": str(ops)})


def test_high5_cross_slug_and_cross_root_pairing_rejected(tmp_path: Path) -> None:
    root_a = tmp_path / "root-a" / "tendcf-ops"
    root_b = tmp_path / "root-b" / "tendcf-ops"
    _site(root_a, "tendcf-public-alice", ansible=True)
    bob_legacy = _site(tmp_path / "ops", "site-public-bob", ansible=True)
    alice_other_root = _site(root_b, "tendcf-public-alice", ansible=True)

    with pytest.raises(sd.SiteDiscoveryError, match="Cross-site pairing mismatch"):
        sd.private_companion_path(
            {"TENDCF_OPS_ROOT": str(root_a), "TENDCF_SITE": "alice"},
            site_dir=bob_legacy,
        )
    with pytest.raises(sd.SiteDiscoveryError, match="Cross-root pairing mismatch"):
        sd.private_companion_path(
            {"TENDCF_OPS_ROOT": str(root_a), "TENDCF_SITE": "alice"},
            site_dir=alice_other_root,
        )


def test_high5_explicit_override_works_when_tendcf_ops_root_set_without_selector(tmp_path: Path) -> None:
    home = tmp_path / "home"
    tendcf_ops = home / "tendcf-ops"
    tendcf_ops.mkdir(parents=True)
    custom_site = _site(tmp_path / "custom", "my-site", ansible=True)

    selection = landing_discover._resolve_site(
        {
            "HOME": str(home),
            "TENDCF_OPS_ROOT": str(tendcf_ops),
            "STAYTURGID_SITE_DIR": str(custom_site),
        }
    )

    assert selection.path == custom_site.resolve()
    assert not (tendcf_ops / "site-private").exists()


def test_medium2_cross_root_bridge_and_mysite_pair_sibling_tendcf_private_without_ops_site_private(
    tmp_path: Path,
) -> None:
    ops = tmp_path / "ops"
    ops.mkdir()
    tendcf_ops = tmp_path / "tendcf-ops"
    real_pub = _site(tendcf_ops, "tendcf-public-alice", ansible=True)
    real_priv = _site(tendcf_ops, "tendcf-private-alice")
    (ops / "site-public-alice").symlink_to(real_pub, target_is_directory=True)

    sel_glob = sd.resolve_site_selection({"OPS_ROOT": str(ops)}, require_ansible_config=True)
    assert sel_glob.path == real_pub.resolve()
    assert sel_glob.slug == "alice"
    assert sel_glob.private_dir == real_priv.resolve()
    assert not (ops / "site-private").exists()

    (ops / ".mysite").symlink_to(real_pub, target_is_directory=True)
    sel_mysite = sd.resolve_site_selection({"OPS_ROOT": str(ops)}, require_ansible_config=True)
    assert sel_mysite.path == real_pub.resolve()
    assert sel_mysite.slug == "alice"
    assert sel_mysite.private_dir == real_priv.resolve()
    assert not (ops / "site-private").exists()


def test_r2_low1_regular_file_at_tendcf_private_fails_closed(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    _site(ops, "tendcf-public-alice", ansible=True)
    (ops / "tendcf-private-alice").write_text("not a dir\n", encoding="utf-8")

    with pytest.raises(sd.SiteDiscoveryError, match="Cannot create private companion|not a directory"):
        sd.resolve_site_selection({"OPS_ROOT": str(ops)}, require_ansible_config=True)


def test_r2_high1_landing_rejects_symlinked_ansible_cfg_into_private_companion(tmp_path: Path) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    priv = _site(tendcf_ops, "tendcf-private-alice", ansible=True)
    wrapper = tmp_path / "wrapper"
    wrapper.mkdir()
    link_cfg = wrapper / "ansible.cfg"
    link_cfg.symlink_to(priv / "ansible.cfg")

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for the private companion"):
        landing_discover._resolve_site({"TENDCF_OPS_ROOT": str(tendcf_ops), "ANSIBLE_CONFIG": str(link_cfg)})


def test_active_site_file_with_legacy_ops_preserves_paired_site_private(tmp_path: Path) -> None:
    home = tmp_path / "home"
    ops = home / "ops"
    pub = _site(ops, "site-public-alice", ansible=True)
    priv = _site(ops, "site-private-alice")
    cfg = home / ".config" / "tendcf" / "active-site"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("alice\n", encoding="utf-8")

    selection = sd.resolve_site_selection({"HOME": str(home)}, require_ansible_config=True)

    assert selection.path == pub.resolve()
    assert selection.slug == "alice"
    assert selection.private_dir == priv.resolve()
    assert not (ops / "site-private").exists()


def test_partial_rename_without_selector_reuses_legacy_site_private(tmp_path: Path) -> None:
    ops = tmp_path / "ops"
    pub = _site(ops, "tendcf-public-alice", ansible=True)
    priv = _site(ops, "site-private-alice")

    selection = sd.resolve_site_selection({"OPS_ROOT": str(ops)}, require_ansible_config=True)
    assert selection.path == pub.resolve()
    assert selection.private_dir == priv.resolve()
    assert not (ops / "tendcf-private-alice").exists()

    paired = sd.private_companion_path(
        {"OPS_ROOT": str(ops), "STAYTURGID_SITE_DIR": str(pub), "STAYTURGID_PRIVATE_DIR": str(priv)},
        site_dir=pub,
    )
    assert paired == priv.resolve()
    assert not (ops / "tendcf-private-alice").exists()


# --- Hardening: strict HOME/tilde, dir_fd/nofollow/CLOEXEC, sanitization ---


def _forbid_path_home(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom() -> Path:
        raise AssertionError("Path.home() fallback must never be called")

    monkeypatch.setattr(Path, "home", staticmethod(_boom))


@pytest.mark.parametrize(
    "bad_env",
    [
        {"HOME": ""},
        {"HOME": "   "},
        {"HOME": " /abs/home"},
        {"HOME": "/abs/home "},
        {"HOME": "relative/home"},
        {"HOME": "~/home"},
        {"HOME": "/abs/a\x00b"},
        {"HOME": "/abs/a\x1bb"},
        {"HOME": "/abs/a\x7fb"},
        {"HOME": "/abs/a\nb"},
        {"HOME": "/abs/a\u202eb"},
        {"HOME": "/abs/a\u200bb"},
        {"HOME": "/abs/a\ud800b"},
        {"HOME": "/abs/a\u2028b"},
        {"HOME": "/abs/a\u2029b"},
    ],
)
def test_home_dir_rejects_invalid_values_without_fallback(
    bad_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_path_home(monkeypatch)
    with pytest.raises(sd.SiteDiscoveryError, match="HOME"):
        sd._home_dir(bad_env)


def test_home_dir_rejects_explicit_none_without_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_path_home(monkeypatch)
    env = cast(dict[str, str], {"HOME": None})
    with pytest.raises(sd.SiteDiscoveryError, match="HOME"):
        sd._home_dir(env)


def test_absent_home_falls_back_to_validated_path_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fallback_home = tmp_path / "fallback-home"
    site = _site(fallback_home / "ops", "site-public-alice", ansible=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fallback_home))

    assert sd.expand_user_path("~", {}) == fallback_home
    assert sd.expand_user_path("~/ops", {}) == fallback_home / "ops"
    assert sd.active_site_config_path({}) == fallback_home / ".config" / "tendcf" / "active-site"
    assert sd.ops_root({}) == (fallback_home / "ops").resolve()
    selection = sd.resolve_site_selection({})
    assert selection.path == site.resolve()

    for bad_home in (
        Path("relative/home"),
        Path("/abs/a\x1bb"),
        Path(" /abs/home"),
        Path("/abs/home "),
        Path("~/home"),
        None,
    ):
        monkeypatch.setattr(Path, "home", staticmethod(lambda bad=bad_home: bad))
        with pytest.raises(sd.SiteDiscoveryError, match="HOME"):
            sd._home_dir({})

    def _fail_home() -> Path:
        raise RuntimeError("no passwd entry")

    monkeypatch.setattr(Path, "home", staticmethod(_fail_home))
    with pytest.raises(sd.SiteDiscoveryError, match="HOME"):
        sd._home_dir({})

    _forbid_path_home(monkeypatch)
    for fn in (
        lambda: sd.expand_user_path("~", {"HOME": ""}),
        lambda: sd.expand_user_path("~/ops", {"HOME": ""}),
        lambda: sd.active_site_config_path({"HOME": ""}),
        lambda: sd.ops_root({"HOME": ""}),
        lambda: sd.resolve_site_selection({"HOME": ""}),
    ):
        with pytest.raises(sd.SiteDiscoveryError, match="HOME"):
            fn()


@pytest.mark.parametrize(
    "bad_xdg",
    [
        "/opt/\x00cfg",
        "/opt/\x1b[31mcfg",
        "/opt/\ncfg",
        "/opt/\rcfg",
        "/opt/\u202ecfg",
        "/opt/\ud800cfg",
        "rel\x1bcfg",
    ],
)
def test_active_site_config_path_rejects_forbidden_xdg_chars(bad_xdg: str) -> None:
    with pytest.raises(sd.SiteDiscoveryError, match="XDG_CONFIG_HOME"):
        sd.active_site_config_path({"HOME": "/opt/h", "XDG_CONFIG_HOME": bad_xdg})


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        " ~/ops",
        "~/ops ",
        " /abs/path",
        "/abs/path ",
        "~otheruser",
        "~otheruser/ops",
        "~/",
        "~//ops",
        "~/\\ops",
        "~\\ops",
        "~/../../etc",
        "~/..",
        "~/ops/../secret",
        "/abs/../etc",
        "../rel",
        "/abs/a\x00b",
        "/abs/a\x1bb",
        "/abs/a\u202eb",
        "/abs/a\ud800b",
        "/abs/a\u2028b",
        "/abs/a\u2029b",
    ],
)
def test_expand_user_path_rejects_malformed_and_forbidden_chars(
    bad_path: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_path_home(monkeypatch)
    with pytest.raises(sd.SiteDiscoveryError):
        sd.expand_user_path(bad_path, {"HOME": str(tmp_path)})
    assert sd.expand_user_path("~/ops/foo..bar", {"HOME": str(tmp_path)}) == tmp_path / "ops" / "foo..bar"


def test_path_helpers_expand_using_env_home_not_expanduser(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_path_home(monkeypatch)
    monkeypatch.setattr(Path, "expanduser", lambda self: (_ for _ in ()).throw(AssertionError("expanduser called")))
    home = tmp_path / "env-home"
    ops = home / "ops"
    pub = _site(ops, "site-public-alice", ansible=True)
    priv = _site(ops, "site-private-alice")

    env = {"HOME": str(home), "OPS_ROOT": str(ops), "TENDCF_SITE": "alice"}
    assert sd.private_companion_path(env, site_dir=Path("~/ops/site-public-alice")) == priv.resolve()
    sd.reject_private_companion_overlay(Path("~/ops/site-public-alice"), env)

    with pytest.raises(sd.SiteDiscoveryError, match="Unsupported tilde"):
        sd.private_companion_path(env, site_dir=Path("~other/site-public-alice"))
    with pytest.raises(sd.SiteDiscoveryError, match="Unsupported tilde"):
        sd.reject_private_companion_overlay(Path("~other/site-public-alice"), env)
    with pytest.raises(sd.SiteDiscoveryError, match="HOME"):
        sd.reject_private_companion_overlay(Path("~/ops/site-public-alice"), {"HOME": ""})
    assert pub.is_dir()


def test_reject_private_overlay_with_absent_home_and_relative_private_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fallback_home = tmp_path / "fallback-home"
    fallback_priv = _site(fallback_home / "ops", "custom-priv")
    other_priv = _site(tmp_path / "ops", "custom-priv")
    other_site = _site(tmp_path / "ops", "site-foo")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fallback_home))

    with pytest.raises(sd.SiteDiscoveryError, match="reserved for the private companion"):
        sd.reject_private_companion_overlay(other_priv, {"STAYTURGID_PRIVATE_DIR": str(other_priv)})
    with pytest.raises(sd.SiteDiscoveryError, match="reserved for the private companion"):
        sd.reject_private_companion_overlay(fallback_priv, {"STAYTURGID_PRIVATE_DIR": "custom-priv"})
    sd.reject_private_companion_overlay(other_site, {"STAYTURGID_PRIVATE_DIR": "rel-priv"})

    _forbid_path_home(monkeypatch)
    with pytest.raises(sd.SiteDiscoveryError, match="HOME"):
        sd.reject_private_companion_overlay(other_priv, {"HOME": ""})
    with pytest.raises(sd.SiteDiscoveryError, match="HOME"):
        sd.reject_private_companion_overlay(other_priv, cast(dict[str, str], {"HOME": None}))


def test_read_active_site_file_rejects_symlink_ancestors_and_special_files(tmp_path: Path) -> None:
    real_xdg = tmp_path / "real-xdg"
    cfg = real_xdg / "tendcf" / "active-site"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("alice\n", encoding="utf-8")

    link_xdg = tmp_path / "link-xdg"
    link_xdg.symlink_to(real_xdg, target_is_directory=True)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(link_xdg / "tendcf" / "active-site")

    dangling_xdg = tmp_path / "dangling-xdg"
    dangling_xdg.symlink_to(tmp_path / "missing-target", target_is_directory=True)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(dangling_xdg / "tendcf" / "active-site")

    fifo_path = real_xdg / "tendcf" / "active-site-fifo"
    os.mkfifo(fifo_path)
    with pytest.raises(sd.SiteDiscoveryError, match="regular file"):
        sd.read_active_site_file(fifo_path)

    with pytest.raises(sd.SiteDiscoveryError, match="regular file"):
        sd.read_active_site_file(cfg.parent)

    oversized = real_xdg / "tendcf" / "active-site-big"
    oversized.write_text("a" * (sd.MAX_ACTIVE_SITE_BYTES + 1), encoding="utf-8")
    with pytest.raises(sd.SiteDiscoveryError, match="exceeds"):
        sd.read_active_site_file(oversized)


@pytest.mark.parametrize(
    "payload",
    [
        b"# \x1b[31mred\x1b[0m\nalice\n",
        b"alice\x7f\n",
        b"alice\x0b\n",
        b"alice\x0c\n",
        "alice\u202e\n".encode("utf-8"),
        "\ufeffalice\n".encode("utf-8"),
        "alice\u2028bob\n".encode("utf-8"),
        "alice\u2029\n".encode("utf-8"),
    ],
)
def test_read_active_site_file_rejects_forbidden_unicode_controls(tmp_path: Path, payload: bytes) -> None:
    cfg = tmp_path / "active-site"
    cfg.write_bytes(payload)
    with pytest.raises(sd.SiteDiscoveryError, match="forbidden control or format character"):
        sd.read_active_site_file(cfg)


def test_read_active_site_file_allows_crlf_and_tabs(tmp_path: Path) -> None:
    cfg = tmp_path / "active-site"
    cfg.write_bytes(b"# comment\r\n\talice\t\r\n")
    assert sd.read_active_site_file(cfg) == "alice"


def test_read_active_site_file_uses_cloexec_and_closes_fd_on_fdopen_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = tmp_path / "active-site"
    cfg.write_text("alice\n", encoding="utf-8")

    opened: list[tuple[int, int | None]] = []
    closed: list[int] = []
    real_open = os.open
    real_close = os.close

    def _spy_open(
        path: str | bytes | os.PathLike[str],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        opened.append((flags, dir_fd))
        return fd

    def _spy_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def _fail_fdopen(fd: int, *args: object, **kwargs: object) -> object:
        raise ValueError(f"injected fdopen failure for {fd}")

    monkeypatch.setattr(os, "open", _spy_open)
    monkeypatch.setattr(os, "close", _spy_close)
    monkeypatch.setattr(os, "fdopen", _fail_fdopen)

    with pytest.raises(ValueError, match="injected fdopen failure"):
        sd.read_active_site_file(cfg)

    cloexec = getattr(os, "O_CLOEXEC", 0)
    assert opened
    assert all((flags & cloexec) == cloexec for flags, _ in opened)
    assert any(isinstance(dir_fd, int) and dir_fd >= 0 for _, dir_fd in opened)
    assert len(closed) >= len(opened)


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        ".",
        "..",
        "foo..bar",
        "foo/bar",
        "foo\\bar",
        "foo\x00bar",
        "foo\x1bbar",
        "foo\u202ebar",
        "foo\ud800bar",
        "foo\u2028bar",
        "foo\u2029bar",
    ],
)
def test_check_exact_site_dir_rejects_invalid_names(tmp_path: Path, bad_name: str) -> None:
    root = tmp_path / "tendcf-ops"
    root.mkdir()
    with pytest.raises(sd.SiteDiscoveryError):
        sd._check_exact_site_dir(root, bad_name, required=True)


def test_check_exact_site_dir_pins_root_with_cloexec_and_dir_fd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_root = tmp_path / "tendcf-ops"
    pub = _site(real_root, "tendcf-public-alice", ansible=True)
    link_root = tmp_path / "link-root"
    link_root.symlink_to(real_root, target_is_directory=True)

    with pytest.raises(sd.SiteDiscoveryError, match="must not be a symlink"):
        sd._check_exact_site_dir(link_root, "tendcf-public-alice", required=True)

    calls: list[tuple[str | bytes | os.PathLike[str], int, int | None]] = []
    real_open = os.open

    def _spy_open(
        path: str | bytes | os.PathLike[str],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        calls.append((path, flags, dir_fd))
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _spy_open)
    resolved = sd._check_exact_site_dir(real_root, "tendcf-public-alice", required=True)

    cloexec = getattr(os, "O_CLOEXEC", 0)
    assert resolved == pub.resolve()
    assert len(calls) == 2
    assert (calls[0][1] & cloexec) == cloexec
    assert calls[1][0] == "tendcf-public-alice"
    assert (calls[1][1] & cloexec) == cloexec
    assert calls[1][2] is not None and calls[1][2] >= 0


def test_ensure_private_dir_refuses_symlink_ancestor_before_mkdir_and_enforces_0700(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_parent = tmp_path / "real-ops"
    real_parent.mkdir()
    link_parent = tmp_path / "link-ops"
    link_parent.symlink_to(real_parent, target_is_directory=True)

    mkdir_calls: list[str | bytes | os.PathLike[str]] = []
    real_mkdir = os.mkdir

    def _spy_mkdir(
        path: str | bytes | os.PathLike[str],
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> None:
        mkdir_calls.append(path)
        real_mkdir(path, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "mkdir", _spy_mkdir)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd._ensure_private_dir(link_parent / "nested" / "site-private", enforce_strict=False)
    assert mkdir_calls == []
    assert not (real_parent / "nested").exists()

    existing = tmp_path / "existing-private"
    existing.mkdir(mode=0o755)
    os.chmod(existing, 0o755)
    sd._ensure_private_dir(existing, enforce_strict=False)
    assert stat.S_IMODE(existing.stat().st_mode) == 0o755

    old_umask = os.umask(0o177)
    try:
        created = sd._ensure_private_dir(tmp_path / "fresh-ops" / "site-private", enforce_strict=False)
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(created.stat().st_mode) == 0o700

    leaf_link = tmp_path / "leaf-link"
    leaf_link.symlink_to(existing, target_is_directory=True)
    with pytest.raises(sd.SiteDiscoveryError, match="must not be a symlink"):
        sd._ensure_private_dir(leaf_link, enforce_strict=False)


def test_safe_resolve_maps_symlink_loop_to_site_discovery_error(tmp_path: Path) -> None:
    loop_a = tmp_path / "loop-a"
    loop_b = tmp_path / "loop-b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)

    with pytest.raises(sd.SiteDiscoveryError, match="symlink loop"):
        sd._safe_resolve(loop_a, label="loop path", strict=True)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink loop"):
        sd._safe_resolve(loop_a, label="loop path", strict=False)


def test_announce_site_selection_strips_ansi_and_unicode_controls() -> None:
    buf = io.StringIO()
    selection = sd.SiteSelection(
        path=Path("/safe/\x1b]0;title\x07\x1b[31mred\x1b[0m\u202e\u2028\u2029\x7f\nsite"),
        source="src\x1b]52;c;abc\x1b\\\x9b2J\x9d0;x\x9c\t\r\n\x07ok",
    )

    sd.announce_site_selection(selection, stream=buf, command="cmd\x1b[1m\x1b]0;unterminated")

    output = buf.getvalue()
    assert output == "cmd: site directory /safe/red site (source: src ok)\n"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("a\x1bP1;2qdata\x1b\\b", "ab"),
        ("a\x90qdata\x9cb", "ab"),
        ("a\x1bXsos\x1b\\b", "ab"),
        ("a\x1bMb", "ab"),
        ("\x1b]0;foo\nbar\x07c", "c"),
        ("ab\ncd", "ab cd"),
        ("ab\r\n\tcd", "ab cd"),
        ("https://u:pw@ex.com/p?foo=bar#frag", "https://ex.com/p"),
        ("(https://u:pw@ex.com/p?token=abc)", "(https://ex.com/p)"),
        ("https://u:p/w@ex.com/p?t=1#f", "https://ex.com/p"),
        ("https://u:123/a/b@ex.com/p?t=1#f", "https://ex.com/p"),
        ("https://u:123/@ex.com/p?t=1#f", "https://ex.com/p"),
        ("https://u:123/@localhost/p?t=1#f", "https://localhost/p"),
        ("https://u:p/w@ex.com:8080/@alice/r?t=1#f", "https://ex.com:8080/@alice/r"),
        ("https://host:8080/@alice/r?t=1#f", "https://host:8080/@alice/r"),
        ("https://example.com/@alice/r?t=1#f", "https://example.com/@alice/r"),
        ("https://u:pw@[2001:db8::1]:8080/p?t=1#f", "https://[2001:db8::1]:8080/p"),
        ("https://[2001:db8::1]:8080/@alice/r?t=1#f", "https://[2001:db8::1]:8080/@alice/r"),
        ("https://u:\x1b[31mpw@ex.com/p?t=1#f", "https://ex.com/p"),
    ],
)
def test_sanitize_terminal_text_strips_dcs_esc_urls_and_collapses_ws(raw: str, expected: str) -> None:
    assert sd._sanitize_terminal_text(raw) == expected


def _install_fake_darwin_root(
    monkeypatch: pytest.MonkeyPatch,
    fake_root: Path,
    *,
    platform: str = "darwin",
    link_uid: int = 0,
    mkdir_calls: list[str | bytes | os.PathLike[str]] | None = None,
) -> None:
    root_st = os.stat(fake_root)
    real_open = os.open
    real_lstat = os.lstat
    real_mkdir = os.mkdir

    def _spy_open(
        path: str | bytes | os.PathLike[str],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        if dir_fd is None and path in ("/", "."):
            return real_open(fake_root, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def _fake_lstat(
        path: str | bytes | os.PathLike[str],
        *,
        dir_fd: int | None = None,
    ) -> os.stat_result:
        st = real_lstat(path, dir_fd=dir_fd)
        if stat.S_ISLNK(st.st_mode) and dir_fd is not None:
            parent_st = os.fstat(dir_fd)
            if (parent_st.st_dev, parent_st.st_ino) == (root_st.st_dev, root_st.st_ino):
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        link_uid,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
        return st

    def _spy_mkdir(
        path: str | bytes | os.PathLike[str],
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> None:
        if mkdir_calls is not None:
            mkdir_calls.append(path)
        real_mkdir(path, mode, dir_fd=dir_fd)

    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(os, "open", _spy_open)
    monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(os, "mkdir", _spy_mkdir)
    monkeypatch.setattr(sd, "_safe_resolve", lambda p, *, label, strict=False: p)


@pytest.mark.parametrize("part", ["var", "tmp", "etc"])
@pytest.mark.parametrize("relative_target", [True, False])
def test_macos_root_symlink_allows_uid0_system_roots_without_mkdir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    part: str,
    relative_target: bool,
) -> None:
    fake_root = tmp_path / "fake-root"
    real_dir = fake_root / "private" / part / "folders" / "ab"
    real_dir.mkdir(parents=True)
    (real_dir / "active-site").write_text("alice\n", encoding="utf-8")
    link_target = f"private/{part}" if relative_target else f"/private/{part}"
    (fake_root / part).symlink_to(link_target, target_is_directory=True)
    mkdir_calls: list[str | bytes | os.PathLike[str]] = []
    _install_fake_darwin_root(monkeypatch, fake_root, mkdir_calls=mkdir_calls)

    virtual_active = Path("/") / part / "folders" / "ab" / "active-site"
    assert sd.read_active_site_file(virtual_active) == "alice"

    virtual_private = Path("/") / part / "folders" / "ab" / "site-private"
    assert sd._ensure_private_dir(virtual_private, enforce_strict=False) == virtual_private
    assert (real_dir / "site-private").is_dir()
    assert stat.S_IMODE((real_dir / "site-private").stat().st_mode) == 0o700
    assert mkdir_calls == ["site-private"]


def test_macos_root_symlink_rejects_untrusted_or_non_root_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_root = tmp_path / "fake-root"
    real_dir = fake_root / "private" / "var" / "folders" / "ab"
    real_dir.mkdir(parents=True)
    (real_dir / "active-site").write_text("alice\n", encoding="utf-8")
    (real_dir / "symleaf").symlink_to(real_dir / "active-site")
    (fake_root / "var").symlink_to("private/var", target_is_directory=True)
    sub_var = fake_root / "sub" / "var"
    sub_var.parent.mkdir()
    sub_var.symlink_to(fake_root / "private" / "var", target_is_directory=True)

    virtual_active = Path("/") / "var" / "folders" / "ab" / "active-site"
    virtual_private = Path("/") / "var" / "folders" / "ab" / "site-private"
    mkdir_calls: list[str | bytes | os.PathLike[str]] = []

    _install_fake_darwin_root(monkeypatch, fake_root, link_uid=1000, mkdir_calls=mkdir_calls)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(virtual_active)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd._ensure_private_dir(virtual_private, enforce_strict=False)
    assert mkdir_calls == []

    _install_fake_darwin_root(monkeypatch, fake_root, platform="linux", link_uid=0, mkdir_calls=mkdir_calls)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(virtual_active)
    assert mkdir_calls == []

    _install_fake_darwin_root(monkeypatch, fake_root, platform="darwin", link_uid=0, mkdir_calls=mkdir_calls)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(Path("/") / "sub" / "var" / "folders" / "ab" / "active-site")
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd._ensure_private_dir(Path("var") / "folders" / "ab" / "site-private", enforce_strict=False)
    with pytest.raises(sd.SiteDiscoveryError, match="must not be a symlink"):
        sd.read_active_site_file(Path("/") / "var" / "folders" / "ab" / "symleaf")
    assert mkdir_calls == []

    (fake_root / "var").unlink()
    (fake_root / "var").symlink_to("../private/var", target_is_directory=True)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(virtual_active)

    (fake_root / "var").unlink()
    (fake_root / "var").symlink_to("private/etc", target_is_directory=True)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(virtual_active)

    (fake_root / "var").unlink()
    (fake_root / "var").symlink_to("private/var", target_is_directory=True)
    real_private = fake_root / "real-private"
    (fake_root / "private").rename(real_private)
    (fake_root / "private").symlink_to(real_private, target_is_directory=True)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(virtual_active)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd._ensure_private_dir(virtual_private, enforce_strict=False)
    assert mkdir_calls == []

    (fake_root / "private").unlink()
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd.read_active_site_file(virtual_active)
    with pytest.raises(sd.SiteDiscoveryError, match="symlink ancestor"):
        sd._ensure_private_dir(virtual_private, enforce_strict=False)
    assert mkdir_calls == []
