"""Configuration precedence tests for the product/site Ansible boundary.

Resolution rule (multi-site-topology.md §4.8): explicit ``ANSIBLE_CONFIG``
wins; else explicit ``STAYTURGID_SITE_DIR``; else ``OPS_ROOT/.mysite``; else
exactly one discovered ``site-*`` checkout excluding ``site-private``.
"""

import subprocess
from pathlib import Path

import ansible_context as ac
import pytest


def write_config(root: Path, inventory: str = "inventory/hosts.yml") -> Path:
    config = root / "ansible.cfg"
    config.write_text(
        f"[defaults]\ninventory = {inventory}\ncollections_path = collections:product-collections\n",
        encoding="utf-8",
    )
    return config


def make_site(root: Path, name: str = "site-example") -> Path:
    site = root / name
    site.mkdir(parents=True)
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")
    return config


def test_explicit_ansible_config_wins_over_site_overlay(tmp_path):
    repo = tmp_path / "product"
    (repo / "ansible").mkdir(parents=True)
    write_config(repo / "ansible")
    site = tmp_path / "site"
    site.mkdir()
    write_config(site)
    explicit = tmp_path / "explicit"
    explicit.mkdir()
    config = write_config(explicit, "inventory/live.yml")
    (explicit / "inventory").mkdir()
    (explicit / "inventory" / "live.yml").write_text("all: {}\n", encoding="utf-8")

    context = ac.resolve_ansible_context(
        repo,
        {"ANSIBLE_CONFIG": str(config), "STAYTURGID_SITE_DIR": str(site)},
    )

    assert context.source == "ANSIBLE_CONFIG"
    assert context.config == config
    assert context.inventory == explicit / "inventory" / "live.yml"
    assert context.collections_path == explicit / "collections"


def test_multiple_inventory_sources_preserve_precedence_and_validate(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site, "generated/inventory,inventory/hosts.yml")
    (site / "generated" / "inventory").mkdir(parents=True)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    context = ac.resolve_ansible_context(tmp_path, {"ANSIBLE_CONFIG": str(config)})

    assert context.inventories == (
        site / "generated" / "inventory",
        site / "inventory" / "hosts.yml",
    )
    assert context.inventory == site / "inventory" / "hosts.yml"
    assert context.inventory_args() == [
        "-i",
        str(site / "generated" / "inventory"),
        "-i",
        str(site / "inventory" / "hosts.yml"),
    ]
    ac.require_inventory(context)


def test_multiple_inventory_sources_fail_when_any_source_is_missing(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site, "generated/inventory,inventory/hosts.yml")
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    context = ac.resolve_ansible_context(tmp_path, {"ANSIBLE_CONFIG": str(config)})

    with pytest.raises(ac.AnsibleConfigError, match="generated/inventory"):
        ac.require_inventory(context)


def test_site_dir_is_selected_when_no_config_is_supplied(tmp_path):
    repo = tmp_path / "product"
    (repo / "ansible").mkdir(parents=True)
    write_config(repo / "ansible")
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    context = ac.resolve_ansible_context(repo, {"STAYTURGID_SITE_DIR": str(site)})

    assert context.source == "STAYTURGID_SITE_DIR"
    assert context.config == config
    ac.require_inventory(context)


def test_explicit_site_dir_without_config_fails(tmp_path):
    """An explicitly selected site dir must not silently fall back anywhere."""
    repo = tmp_path / "product"
    (repo / "ansible").mkdir(parents=True)
    write_config(repo / "ansible")

    with pytest.raises(ac.AnsibleConfigError, match="STAYTURGID_SITE_DIR"):
        ac.resolve_ansible_context(repo, {"STAYTURGID_SITE_DIR": str(tmp_path / "missing-site")})


def test_single_site_checkout_is_discovered_under_ops_root(tmp_path):
    repo = tmp_path / "ops" / "product"
    (repo / "ansible").mkdir(parents=True)
    write_config(repo / "ansible")
    config = make_site(tmp_path / "ops", "site-example")

    context = ac.resolve_ansible_context(repo, {"OPS_ROOT": str(tmp_path / "ops")})

    assert context.source == "site-* discovery"
    assert context.config == config
    ac.require_inventory(context)


def test_zero_discovered_sites_fails_with_instructions(tmp_path):
    """No silent default: an empty OPS_ROOT names the knobs to set."""
    repo = tmp_path / "ops" / "product"
    (repo / "ansible").mkdir(parents=True)
    write_config(repo / "ansible")

    with pytest.raises(ac.AnsibleConfigError, match="ANSIBLE_CONFIG, STAYTURGID_SITE_DIR, or OPS_ROOT/.mysite"):
        ac.resolve_ansible_context(repo, {"OPS_ROOT": str(tmp_path / "ops")})
    assert (tmp_path / "ops" / "site-private").is_dir()


def test_multiple_discovered_sites_fail_with_instructions(tmp_path):
    repo = tmp_path / "ops" / "product"
    (repo / "ansible").mkdir(parents=True)
    write_config(repo / "ansible")
    make_site(tmp_path / "ops", "site-alpha")
    make_site(tmp_path / "ops", "site-beta")

    with pytest.raises(ac.AnsibleConfigError, match="Ambiguous site overlay"):
        ac.resolve_ansible_context(repo, {"OPS_ROOT": str(tmp_path / "ops")})


def test_explicit_private_companion_is_rejected(tmp_path):
    repo = tmp_path / "repo"
    site = tmp_path / "ops" / "site-private"
    site.mkdir(parents=True)
    write_config(site)

    with pytest.raises(ac.AnsibleConfigError, match="reserved for the private companion"):
        ac.resolve_ansible_context(
            repo,
            {
                "OPS_ROOT": str(tmp_path / "ops"),
                "STAYTURGID_SITE_DIR": str(site),
            },
        )


def test_no_operator_specific_default_in_module_source():
    """Gemini #2 regression: the public product hardcodes no site checkout name."""
    source = Path(ac.__file__).read_text(encoding="utf-8")
    assert "site-djbclark" not in source


def test_missing_explicit_config_has_actionable_error(tmp_path):
    with pytest.raises(ac.AnsibleConfigError, match="ANSIBLE_CONFIG points to a missing file"):
        ac.resolve_ansible_context(tmp_path, {"ANSIBLE_CONFIG": str(tmp_path / "missing.cfg")})


def test_inventory_containing_only_separators_has_actionable_error(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site, " , , ")

    with pytest.raises(ac.AnsibleConfigError, match=r"no \[defaults\] inventory"):
        ac.resolve_ansible_context(tmp_path, {"ANSIBLE_CONFIG": str(config)})


# ---------------------------------------------------------------------------
# Zero-host guard (H3)
# ---------------------------------------------------------------------------


def _context_for(tmp_path: Path) -> ac.AnsibleContext:
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text(
        "all:\n  children:\n    stayturgid:\n      hosts:\n        oneui-device:\n",
        encoding="utf-8",
    )
    return ac.resolve_ansible_context(tmp_path, {"ANSIBLE_CONFIG": str(config)})


def test_require_limit_hosts_returns_matches(tmp_path, monkeypatch):
    context = _context_for(tmp_path)

    class R:
        returncode = 0
        stdout = "  hosts (1):\n    oneui-device\n"
        stderr = ""

    monkeypatch.setattr(ac.subprocess, "run", lambda *a, **k: R())
    assert ac.require_limit_hosts(context, "oneui-device") == ["oneui-device"]


def test_require_limit_hosts_zero_matches_names_config(tmp_path, monkeypatch):
    """A limit matching no hosts must fail and name the config that was used."""
    context = _context_for(tmp_path)

    class R:
        returncode = 0
        stdout = "  hosts (0):\n"
        stderr = ""

    monkeypatch.setattr(ac.subprocess, "run", lambda *a, **k: R())
    with pytest.raises(ac.AnsibleConfigError, match=str(context.config)):
        ac.require_limit_hosts(context, "no-such-host")


def test_resolved_env_pins_selected_config(tmp_path):
    """H3 regression: entry points must honor the caller's explicit config."""
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    env = ac.resolved_env(tmp_path, {"ANSIBLE_CONFIG": str(config)})

    assert env["ANSIBLE_CONFIG"] == str(config)
    assert env["STAYTURGID_ROOT"] == str(tmp_path)
    assert env["ANSIBLE_ROLES_PATH"] == str(tmp_path / "ansible" / "roles")
    assert env["ANSIBLE_COLLECTIONS_PATH"] == (f"{tmp_path / '.ansible' / 'collections'}:{tmp_path}")


def test_resolved_env_preserves_additional_ansible_search_paths(tmp_path):
    """Product paths are authoritative without hiding caller-owned extensions."""
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    env = ac.resolved_env(
        tmp_path,
        {
            "ANSIBLE_CONFIG": str(config),
            "ANSIBLE_ROLES_PATH": "/site/roles",
            "ANSIBLE_COLLECTIONS_PATH": "/site/collections",
        },
    )

    assert env["ANSIBLE_ROLES_PATH"] == f"{tmp_path / 'ansible' / 'roles'}:/site/roles"
    assert env["ANSIBLE_COLLECTIONS_PATH"] == (f"{tmp_path / '.ansible' / 'collections'}:{tmp_path}:/site/collections")


def test_resolved_env_enables_profile_tasks_callback(tmp_path):
    """#57: real per-task timing must be on regardless of the selected site config."""
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    env = ac.resolved_env(tmp_path, {"ANSIBLE_CONFIG": str(config)})

    assert env["ANSIBLE_CALLBACKS_ENABLED"] == "ansible.posix.profile_tasks"


def test_resolved_env_defaults_to_smart_fact_gathering(tmp_path):
    """#166: the three localhost plays at the end of site.yml gather facts once."""
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    env = ac.resolved_env(tmp_path, {"ANSIBLE_CONFIG": str(config)})
    assert env["ANSIBLE_GATHERING"] == "smart"

    env = ac.resolved_env(tmp_path, {"ANSIBLE_CONFIG": str(config), "ANSIBLE_GATHERING": "explicit"})
    assert env["ANSIBLE_GATHERING"] == "explicit"  # a caller's choice wins


def test_resolved_env_disables_objc_fork_safety_for_workers(tmp_path):
    """macOS aborts a forked worker running lookup('url'): 'A worker was found in a dead state'."""
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    env = ac.resolved_env(tmp_path, {"ANSIBLE_CONFIG": str(config)})
    assert env["OBJC_DISABLE_INITIALIZE_FORK_SAFETY"] == "YES"

    env = ac.resolved_env(tmp_path, {"ANSIBLE_CONFIG": str(config), "OBJC_DISABLE_INITIALIZE_FORK_SAFETY": "NO"})
    assert env["OBJC_DISABLE_INITIALIZE_FORK_SAFETY"] == "NO"  # a caller's choice wins


def test_resolved_env_preserves_additional_callbacks(tmp_path):
    """A caller-configured callback list keeps its entries alongside profile_tasks."""
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    env = ac.resolved_env(
        tmp_path,
        {"ANSIBLE_CONFIG": str(config), "ANSIBLE_CALLBACKS_ENABLED": "community.general.diy"},
    )

    assert env["ANSIBLE_CALLBACKS_ENABLED"] == "ansible.posix.profile_tasks,community.general.diy"


def test_resolved_env_does_not_duplicate_profile_tasks(tmp_path):
    """If a site already enables profile_tasks explicitly, don't list it twice."""
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)
    (site / "inventory").mkdir()
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    env = ac.resolved_env(
        tmp_path,
        {"ANSIBLE_CONFIG": str(config), "ANSIBLE_CALLBACKS_ENABLED": "ansible.posix.profile_tasks"},
    )

    assert env["ANSIBLE_CALLBACKS_ENABLED"] == "ansible.posix.profile_tasks"


# ---------------------------------------------------------------------------
# require_fresh_checkout — guards against a `main/<repo>` reference checkout
# silently going stale or dirty (2026-08-02 incident: two merged fixes looked
# deployed but weren't, because the checkout used to apply them was 10
# commits behind origin/master and nothing noticed).
# ---------------------------------------------------------------------------


def _git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def _init_repo_with_origin(tmp_path: Path) -> Path:
    """A bare 'origin' plus a real clone, both under git identity for commits."""
    origin = tmp_path / "origin.git"
    origin.mkdir()
    _git("init", "--quiet", "--bare", "--initial-branch=master", cwd=origin)

    clone = tmp_path / "clone"
    _git("clone", "--quiet", str(origin), str(clone), cwd=tmp_path)
    _git("config", "user.email", "test@example.com", cwd=clone)
    _git("config", "user.name", "Test", cwd=clone)
    (clone / "README.md").write_text("initial\n", encoding="utf-8")
    _git("add", "README.md", cwd=clone)
    _git("commit", "--quiet", "-m", "initial", cwd=clone)
    _git("push", "--quiet", "origin", "master", cwd=clone)
    return clone


def test_require_fresh_checkout_passes_when_up_to_date(tmp_path):
    clone = _init_repo_with_origin(tmp_path)
    ac.require_fresh_checkout(clone, {})  # must not raise


def test_require_fresh_checkout_fails_when_behind(tmp_path):
    clone = _init_repo_with_origin(tmp_path)
    origin = tmp_path / "origin.git"

    # A second clone pushes a new commit the first clone never fetches.
    other = tmp_path / "other-clone"
    _git("clone", "--quiet", str(origin), str(other), cwd=tmp_path)
    _git("config", "user.email", "test@example.com", cwd=other)
    _git("config", "user.name", "Test", cwd=other)
    (other / "README.md").write_text("updated\n", encoding="utf-8")
    _git("commit", "--quiet", "-am", "update", cwd=other)
    _git("push", "--quiet", "origin", "master", cwd=other)

    with pytest.raises(ac.AnsibleConfigError, match="1 commit"):
        ac.require_fresh_checkout(clone, {})


def test_require_fresh_checkout_fails_when_dirty(tmp_path):
    clone = _init_repo_with_origin(tmp_path)
    (clone / "README.md").write_text("uncommitted local edit\n", encoding="utf-8")

    with pytest.raises(ac.AnsibleConfigError, match="uncommitted"):
        ac.require_fresh_checkout(clone, {})


def test_require_fresh_checkout_skip_env_var_bypasses(tmp_path):
    clone = _init_repo_with_origin(tmp_path)
    (clone / "README.md").write_text("uncommitted local edit\n", encoding="utf-8")

    ac.require_fresh_checkout(clone, {"STAYTURGID_SKIP_FRESHNESS_CHECK": "1"})  # must not raise


def test_require_fresh_checkout_skips_under_ci(tmp_path):
    """A CI checkout is always exactly the PR's own content -- 'behind
    origin/master' there is normal (master moved on since branching), not
    the stale-reference-checkout failure mode this guards against. Real
    regression: this check initially broke CI's own --syntax-check runs."""
    clone = _init_repo_with_origin(tmp_path)
    (clone / "README.md").write_text("uncommitted local edit\n", encoding="utf-8")

    ac.require_fresh_checkout(clone, {"CI": "true"})  # must not raise


def test_require_fresh_checkout_warns_but_does_not_raise_when_fetch_fails(tmp_path, capsys):
    clone = _init_repo_with_origin(tmp_path)
    _git("remote", "set-url", "origin", "/nonexistent/path/that/does/not/exist.git", cwd=clone)

    ac.require_fresh_checkout(clone, {})  # must not raise

    assert "WARNING" in capsys.readouterr().err


def test_require_fresh_checkout_skips_non_git_directory(tmp_path):
    plain = tmp_path / "not-a-repo"
    plain.mkdir()

    ac.require_fresh_checkout(plain, {})  # must not raise


# ---------------------------------------------------------------------------
# Stage 0 dual-read (frdminc/tendcf#98): ~/tendcf-ops + pair-bound selection
# ---------------------------------------------------------------------------


def test_resolve_ansible_context_from_tendcf_ops_and_tendcf_site(tmp_path):
    repo = tmp_path / "product"
    (repo / "ansible").mkdir(parents=True)
    write_config(repo / "ansible")
    tendcf_ops = tmp_path / "tendcf-ops"
    config = make_site(tendcf_ops, "tendcf-public-alice")
    make_site(tendcf_ops, "tendcf-public-bob")

    context = ac.resolve_ansible_context(
        repo,
        {"TENDCF_OPS_ROOT": str(tendcf_ops), "TENDCF_SITE": "alice"},
    )

    assert context.source == "TENDCF_SITE"
    assert context.config == config.resolve()
    assert context.slug == "alice"
    assert context.private_dir == (tendcf_ops / "tendcf-private-alice").resolve()
    assert (tendcf_ops / "tendcf-private-alice").is_dir()
    assert not (tendcf_ops / "site-private").exists()
    ac.require_inventory(context)


def test_resolve_ansible_context_rejects_tendcf_private_overlay(tmp_path):
    repo = tmp_path / "product"
    tendcf_ops = tmp_path / "tendcf-ops"
    priv = tendcf_ops / "tendcf-private-alice"
    priv.mkdir(parents=True)
    write_config(priv)

    with pytest.raises(ac.AnsibleConfigError, match="reserved for the private companion"):
        ac.resolve_ansible_context(
            repo,
            {"TENDCF_OPS_ROOT": str(tendcf_ops), "STAYTURGID_SITE_DIR": str(priv)},
        )


def test_resolve_ansible_context_explicit_tendcf_public_pairs_private_without_site_private(tmp_path):
    repo = tmp_path / "product"
    tendcf_ops = tmp_path / "tendcf-ops"
    config = make_site(tendcf_ops, "tendcf-public-alice")

    context = ac.resolve_ansible_context(
        repo,
        {
            "TENDCF_OPS_ROOT": str(tendcf_ops),
            "STAYTURGID_SITE_DIR": str(tendcf_ops / "tendcf-public-alice"),
        },
    )

    assert context.config == config.resolve()
    assert context.slug == "alice"
    assert context.private_dir == (tendcf_ops / "tendcf-private-alice").resolve()
    assert (tendcf_ops / "tendcf-private-alice").is_dir()
    assert not (tendcf_ops / "site-private").exists()


def test_resolve_ansible_context_missing_tendcf_public_does_not_create_private_dir(tmp_path):
    repo = tmp_path / "product"
    missing_parent = tmp_path / "nonexistent-root"

    with pytest.raises(ac.AnsibleConfigError, match="missing"):
        ac.resolve_ansible_context(
            repo,
            {"STAYTURGID_SITE_DIR": str(missing_parent / "tendcf-public-typo")},
        )

    assert not missing_parent.exists()


def test_resolve_ansible_context_explicit_site_works_with_tendcf_ops_root_without_selector(tmp_path):
    home = tmp_path / "home"
    tendcf_ops = home / "tendcf-ops"
    tendcf_ops.mkdir(parents=True)
    repo = tmp_path / "product"
    config = make_site(tmp_path / "custom", "my-site")

    context = ac.resolve_ansible_context(
        repo,
        {
            "HOME": str(home),
            "TENDCF_OPS_ROOT": str(tendcf_ops),
            "ANSIBLE_CONFIG": str(config),
        },
    )

    assert context.config == config.resolve()
    assert not (tendcf_ops / "site-private").exists()


def test_resolve_ansible_context_rejects_symlinked_ansible_cfg_into_private_companion(tmp_path):
    repo = tmp_path / "product"
    tendcf_ops = tmp_path / "tendcf-ops"
    priv = tendcf_ops / "tendcf-private-alice"
    priv.mkdir(parents=True)
    priv_cfg = write_config(priv)
    wrapper = tmp_path / "wrapper"
    wrapper.mkdir()
    link_cfg = wrapper / "ansible.cfg"
    link_cfg.symlink_to(priv_cfg)

    with pytest.raises(ac.AnsibleConfigError, match="reserved for the private companion"):
        ac.resolve_ansible_context(
            repo,
            {"TENDCF_OPS_ROOT": str(tendcf_ops), "ANSIBLE_CONFIG": str(link_cfg)},
        )


def test_resolve_ansible_context_tendcf_ops_without_selector_fails_closed(tmp_path):
    repo = tmp_path / "product"
    tendcf_ops = tmp_path / "tendcf-ops"
    make_site(tendcf_ops, "tendcf-public-alice")

    with pytest.raises(ac.AnsibleConfigError, match="never globs a sole directory"):
        ac.resolve_ansible_context(repo, {"TENDCF_OPS_ROOT": str(tendcf_ops)})

    assert not (tendcf_ops / "site-private").exists()


# ---------------------------------------------------------------------------
# Hardening guards: config I/O, path expansion, validation, and subprocesses
# ---------------------------------------------------------------------------


def test_config_value_rejects_symlink_fifo_oversized_non_utf8_and_nul(tmp_path):
    import os

    target = tmp_path / "real.cfg"
    target.write_text("[defaults]\ninventory = hosts.yml\n", encoding="utf-8")
    link = tmp_path / "link.cfg"
    link.symlink_to(target)
    with pytest.raises(ac.AnsibleConfigError, match="Cannot read Ansible config"):
        ac._config_value(link, "inventory")

    fifo = tmp_path / "pipe.cfg"
    os.mkfifo(fifo)
    with pytest.raises(ac.AnsibleConfigError, match="regular file"):
        ac._config_value(fifo, "inventory")

    oversized = tmp_path / "big.cfg"
    oversized.write_bytes(b"[defaults]\ninventory = " + b"a" * ac.MAX_CONFIG_BYTES)
    with pytest.raises(ac.AnsibleConfigError, match="exceeds"):
        ac._config_value(oversized, "inventory")

    invalid_utf8 = tmp_path / "bad-utf8.cfg"
    invalid_utf8.write_bytes(b"[defaults]\ninventory = \xff\xfe\n")
    with pytest.raises(ac.AnsibleConfigError, match="Cannot read Ansible config"):
        ac._config_value(invalid_utf8, "inventory")

    with pytest.raises(ac.AnsibleConfigError, match="NUL byte"):
        ac._config_value(Path("bad\x00.cfg"), "inventory")


def test_config_value_sanitizes_control_chars_in_error_detail(tmp_path):
    bad_path = tmp_path / "esc\x1b[31m\nfile.cfg"
    with pytest.raises(ac.AnsibleConfigError) as excinfo:
        ac._config_value(bad_path, "inventory")
    msg = str(excinfo.value)
    assert "\x1b" not in msg
    assert "\n" not in msg


def test_expand_path_honors_environ_and_rejects_invalid_home_or_controls(tmp_path, monkeypatch):
    base = tmp_path / "base"
    custom_home = tmp_path / "custom-home"
    monkeypatch.setenv("HOME", str(tmp_path / "process-home"))
    monkeypatch.setattr(Path, "home", lambda: pytest.fail("pwd/Path.home fallback must not be used"))

    assert ac._expand_path("~/inv/hosts.yml", base=base, environ={"HOME": str(custom_home)}) == (
        custom_home / "inv" / "hosts.yml"
    )
    assert ac._expand_path("~", base=base, environ={"HOME": str(custom_home)}) == custom_home
    assert ac._expand_path("rel/hosts.yml", base=base, environ={}) == base / "rel" / "hosts.yml"

    for bad_env in (
        {},
        {"HOME": ""},
        {"HOME": "   "},
        {"HOME": f" {custom_home}"},
        {"HOME": f"{custom_home} "},
        {"HOME": f"{custom_home}\n"},
        {"HOME": f"{custom_home}\x00"},
        {"HOME": f"{custom_home}\x1b"},
        {"HOME": "relative/home"},
    ):
        with pytest.raises(ac.AnsibleConfigError):
            ac._expand_path("~/inv/hosts.yml", base=base, environ=bad_env)

    with pytest.raises(ac.AnsibleConfigError, match="Unsupported tilde user"):
        ac._expand_path("~otheruser/hosts.yml", base=base, environ={"HOME": str(custom_home)})

    for bad_value in ("", "hosts\x00.yml", "hosts\n.yml", "hosts\x1b.yml", "hosts\x7f.yml"):
        with pytest.raises(ac.AnsibleConfigError):
            ac._expand_path(bad_value, base=base, environ={"HOME": str(custom_home)})


def test_resolve_ansible_context_collections_whitespace_fallback_and_environ_tilde(tmp_path):
    import os

    repo = tmp_path / "product"
    site = tmp_path / "site"
    site.mkdir()
    home = tmp_path / "caller-home"
    config = site / "ansible.cfg"
    config.write_text(
        f"[defaults]\ninventory = ~/inv/hosts.yml\ncollections_path =    {os.pathsep}/fallback/collections\n",
        encoding="utf-8",
    )

    context = ac.resolve_ansible_context(
        repo,
        {"HOME": str(home), "ANSIBLE_CONFIG": str(config)},
        announce=False,
    )

    assert context.inventory == (home / "inv" / "hosts.yml").resolve()
    assert context.collections_path == (repo / ".ansible" / "collections").resolve()


def test_resolve_ansible_context_rejects_control_chars_and_eloop(tmp_path, monkeypatch):
    import errno

    repo = tmp_path / "product"
    site = tmp_path / "site"
    site.mkdir()
    config = write_config(site)

    for key in ("ANSIBLE_CONFIG", "STAYTURGID_SITE_DIR"):
        for bad in (f"{config}\x00", f"{config}\n", f"{config}\x1b"):
            with pytest.raises(ac.AnsibleConfigError, match="NUL or control characters"):
                ac.resolve_ansible_context(repo, {key: bad}, announce=False)

    bad_inv_cfg = tmp_path / "bad-inv" / "ansible.cfg"
    bad_inv_cfg.parent.mkdir()
    bad_inv_cfg.write_text("[defaults]\ninventory = hosts\x1b.yml\n", encoding="utf-8")
    with pytest.raises(ac.AnsibleConfigError, match="inventory"):
        ac.resolve_ansible_context(repo, {"ANSIBLE_CONFIG": str(bad_inv_cfg)}, announce=False)

    bad_col_cfg = tmp_path / "bad-col" / "ansible.cfg"
    bad_col_cfg.parent.mkdir()
    bad_col_cfg.write_text("[defaults]\ninventory = hosts.yml\ncollections_path = cols\x1bdir\n", encoding="utf-8")
    with pytest.raises(ac.AnsibleConfigError, match="collections_path"):
        ac.resolve_ansible_context(repo, {"ANSIBLE_CONFIG": str(bad_col_cfg)}, announce=False)

    orig_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self == config:
            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    with pytest.raises(ac.AnsibleConfigError, match="Too many levels of symbolic links"):
        ac.resolve_ansible_context(repo, {"ANSIBLE_CONFIG": str(config)}, announce=False)


def test_require_limit_hosts_validation_and_valid_limit_syntax(tmp_path, monkeypatch):
    from types import SimpleNamespace

    context = _context_for(tmp_path)
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=0, stdout="  hosts (1):\n    oneui-device\n", stderr="")

    monkeypatch.setattr(ac.subprocess, "run", fake_run)

    for valid in ("!other", "&group", "~oneui.*", "a:b", "a,b", ""):
        assert ac.require_limit_hosts(context, valid) == ["oneui-device"]
    assert calls[0][1]["stdin"] is subprocess.DEVNULL
    assert calls[0][1]["encoding"] == "utf-8"
    assert calls[0][1]["errors"] == "replace"
    assert calls[0][1]["timeout"] == 60.0

    for bad_limit in ("-e", "--extra-vars=x=1", "  --help", "host\x00evil", "host\nevil", "host\x1bevil"):
        with pytest.raises(ac.AnsibleConfigError):
            ac.require_limit_hosts(context, bad_limit)

    from typing import Any

    non_str_limit: Any = 123
    with pytest.raises(ac.AnsibleConfigError, match="string"):
        ac.require_limit_hosts(context, non_str_limit)

    for bad_timeout in (0, -1, float("inf"), float("nan"), 86401.0, True):
        with pytest.raises(ac.AnsibleConfigError, match="timeout"):
            ac.require_limit_hosts(context, "oneui-device", timeout=bad_timeout)

    nul_ctx = ac.AnsibleContext(
        config=context.config,
        inventory=Path("inv\x00hosts.yml"),
        inventories=(Path("inv\x00hosts.yml"),),
        collections_path=context.collections_path,
        source=context.source,
    )
    with pytest.raises(ac.AnsibleConfigError, match="NUL byte"):
        ac.require_limit_hosts(nul_ctx, "oneui-device")


def test_require_limit_hosts_handles_timeout_oserror_and_non_int_returncode(tmp_path, monkeypatch):
    from types import SimpleNamespace

    context = _context_for(tmp_path)

    def raise_timeout(*a, **k):
        raise subprocess.TimeoutExpired(cmd="ansible", timeout=60.0, stderr=b"boom\x1b[31m\nnext")

    monkeypatch.setattr(ac.subprocess, "run", raise_timeout)
    with pytest.raises(ac.AnsibleConfigError) as excinfo:
        ac.require_limit_hosts(context, "oneui-device")
    assert "\x1b" not in str(excinfo.value)
    assert "\n" not in str(excinfo.value)
    assert "boom" in str(excinfo.value)

    def raise_oserror(*a, **k):
        raise FileNotFoundError("ansible not found")

    monkeypatch.setattr(ac.subprocess, "run", raise_oserror)
    with pytest.raises(ac.AnsibleConfigError, match="ansible not found"):
        ac.require_limit_hosts(context, "oneui-device")

    for bad_rc in (False, True, None, "0", 0.0):
        monkeypatch.setattr(
            ac.subprocess,
            "run",
            lambda *a, rc=bad_rc, **k: SimpleNamespace(
                returncode=rc, stdout="  hosts (1):\n    oneui-device\n", stderr=""
            ),
        )
        with pytest.raises(ac.AnsibleConfigError, match="invalid return code"):
            ac.require_limit_hosts(context, "oneui-device")


def test_require_fresh_checkout_guards_fetch_rev_list_status_and_nul(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    with pytest.raises(ac.AnsibleConfigError, match="NUL byte"):
        ac.require_fresh_checkout(Path("repo\x00bad"), {})

    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    seen_kwargs: list[dict[str, object]] = []

    def fetch_timeout(cmd, **kwargs):
        seen_kwargs.append(kwargs)
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=15, stderr="slow\x1b[31m\nnet")

    monkeypatch.setattr(ac.subprocess, "run", fetch_timeout)
    ac.require_fresh_checkout(repo, {})
    err = capsys.readouterr().err
    assert "WARNING:" in err
    assert "\x1b" not in err
    assert seen_kwargs[0]["stdin"] is subprocess.DEVNULL
    assert seen_kwargs[0]["encoding"] == "utf-8"
    assert seen_kwargs[0]["errors"] == "replace"
    assert seen_kwargs[0]["timeout"] == 15

    monkeypatch.setattr(ac.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("no git")))
    ac.require_fresh_checkout(repo, {})
    assert "no git" in capsys.readouterr().err

    monkeypatch.setattr(
        ac.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=False, stdout="", stderr="err\x1b[31m\x00line\n2"),
    )
    ac.require_fresh_checkout(repo, {})
    err = capsys.readouterr().err
    assert "WARNING:" in err
    assert "\x1b" not in err
    assert "\x00" not in err
    assert "\n" not in err.rstrip("\n")

    def rev_list_timeout(cmd, **kwargs):
        if "fetch" in cmd:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if "rev-list" in cmd:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=15)
        return SimpleNamespace(returncode=False, stdout="M dirty.py\n", stderr="")

    monkeypatch.setattr(ac.subprocess, "run", rev_list_timeout)
    ac.require_fresh_checkout(repo, {})
    err = capsys.readouterr().err
    assert "rev-list" in err
    assert "git status" in err
    assert "invalid return code False" in err

    def rev_list_bool_rc_and_status_oserror(cmd, **kwargs):
        if "fetch" in cmd:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if "rev-list" in cmd:
            return SimpleNamespace(returncode=False, stdout="3\n", stderr="")
        raise OSError("status boom")

    monkeypatch.setattr(ac.subprocess, "run", rev_list_bool_rc_and_status_oserror)
    ac.require_fresh_checkout(repo, {})
    err = capsys.readouterr().err
    assert "rev-list" in err
    assert "invalid return code False" in err
    assert "status boom" in err
