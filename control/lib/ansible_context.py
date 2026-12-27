"""Resolve the Ansible site overlay used by product-side entry points."""

from __future__ import annotations

import configparser
import io
import math
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, TextIO

MAX_CONFIG_BYTES = 1 * 1024 * 1024
DEFAULT_LIST_HOSTS_TIMEOUT_SECONDS = 60.0
MAX_SUBPROCESS_TIMEOUT_SECONDS = 86400.0
_GIT_TIMEOUT_SECONDS = 15

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")

if __package__:
    from .site_discovery import (
        SiteDiscoveryError,
        SiteSelection,
        announce_site_selection,
        ensure_private_companion,
        expand_user_path,
        extract_tendcf_public_slug,
        reject_private_companion_overlay,
        resolve_site_selection,
    )
else:  # direct import with control/lib on sys.path
    from site_discovery import (  # type: ignore[no-redef]
        SiteDiscoveryError,
        SiteSelection,
        announce_site_selection,
        ensure_private_companion,
        expand_user_path,
        extract_tendcf_public_slug,
        reject_private_companion_overlay,
        resolve_site_selection,
    )


class AnsibleConfigError(RuntimeError):
    """The selected Ansible configuration cannot be used for a deployment."""


@dataclass(frozen=True)
class AnsibleContext:
    """Resolved configuration paths for one product invocation."""

    config: Path
    inventory: Path
    collections_path: Path
    source: str
    inventories: tuple[Path, ...] = ()
    slug: str | None = None
    private_dir: Path | None = None

    @property
    def site_dir(self) -> Path:
        """Directory containing the selected site Ansible configuration."""

        return self.config.parent

    def inventory_args(self) -> list[str]:
        """Return Ansible CLI arguments preserving all configured sources."""

        return [arg for path in self.inventory_paths for arg in ("-i", str(path))]

    @property
    def inventory_paths(self) -> tuple[Path, ...]:
        """Return every inventory source, including legacy single-source contexts."""

        return self.inventories or (self.inventory,)


def _has_control_chars(value: str) -> bool:
    return _CONTROL_CHAR_RE.search(value) is not None


def _reject_control_chars(value: str, *, label: str) -> None:
    if _has_control_chars(value):
        raise AnsibleConfigError(f"{label} contains NUL or control characters")


def _sanitize_detail(text: str) -> str:
    return _CONTROL_CHAR_RE.sub(" ", text).strip()


def _safe_resolve(path: Path, *, label: str) -> Path:
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise AnsibleConfigError(
            f"Cannot resolve {label} {_sanitize_detail(str(path))}: {_sanitize_detail(str(exc))}"
        ) from exc


def _strict_home_dir(env: Mapping[str, str]) -> Path:
    home = env.get("HOME")
    if home is None or not isinstance(home, str) or not home or not home.strip():
        raise AnsibleConfigError("HOME must be set to expand '~' paths")
    if _has_control_chars(home):
        raise AnsibleConfigError("HOME contains NUL or control characters")
    if home != home.strip():
        raise AnsibleConfigError("HOME must not have leading or trailing whitespace to expand '~' paths")
    home_path = Path(home)
    if not home_path.is_absolute():
        raise AnsibleConfigError("HOME must be an absolute path to expand '~' paths")
    return home_path


def _expand_path(value: str, *, base: Path, environ: Mapping[str, str] | None = None) -> Path:
    if not isinstance(value, str):
        raise AnsibleConfigError(f"Ansible path must be a string, got {type(value).__name__}")
    _reject_control_chars(value, label="Ansible path")
    if not value:
        raise AnsibleConfigError("Ansible path must not be empty")
    if value.startswith("~"):
        env = os.environ if environ is None else environ
        home = _strict_home_dir(env)
        try:
            path = expand_user_path(value, {"HOME": str(home)}, label="Ansible path")
        except (SiteDiscoveryError, ValueError) as exc:
            raise AnsibleConfigError(_sanitize_detail(str(exc))) from exc
    else:
        path = Path(value)
    return path if path.is_absolute() else base / path


def _config_value(config: Path, name: str) -> str:
    config_str = str(config)
    if "\x00" in config_str:
        raise AnsibleConfigError("Ansible config path contains a NUL byte")
    safe_config = _sanitize_detail(config_str)
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(config, flags)
    except OSError as exc:
        raise AnsibleConfigError(f"Cannot read Ansible config {safe_config}: {_sanitize_detail(str(exc))}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AnsibleConfigError(f"Ansible config must be a regular file: {safe_config}")
        if st.st_size > MAX_CONFIG_BYTES:
            raise AnsibleConfigError(f"Ansible config exceeds {MAX_CONFIG_BYTES} bytes: {safe_config}")
        stream = os.fdopen(fd, "rb")
    except AnsibleConfigError:
        os.close(fd)
        raise
    except (OSError, ValueError) as exc:
        os.close(fd)
        raise AnsibleConfigError(f"Cannot read Ansible config {safe_config}: {_sanitize_detail(str(exc))}") from exc
    except BaseException:
        os.close(fd)
        raise

    parser = configparser.ConfigParser(interpolation=None)
    try:
        with stream:
            data = stream.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise AnsibleConfigError(f"Ansible config exceeds {MAX_CONFIG_BYTES} bytes: {safe_config}")
        text = data.decode("utf-8")
        parser.read_file(io.StringIO(text))
        return parser.get("defaults", name, fallback="").strip()
    except AnsibleConfigError:
        raise
    except (OSError, UnicodeError, configparser.Error, ValueError) as exc:
        raise AnsibleConfigError(f"Cannot read Ansible config {safe_config}: {_sanitize_detail(str(exc))}") from exc


def resolve_ansible_context(
    repo_root: Path,
    environ: Mapping[str, str] | None = None,
    *,
    announce: bool = True,
    announcement_stream: TextIO | None = None,
) -> AnsibleContext:
    """Return the explicit, site-directory, or discovered-overlay Ansible context.

    Precedence is ``ANSIBLE_CONFIG``, ``STAYTURGID_SITE_DIR``, pair-bound
    ``TENDCF_SITE`` / XDG ``active-site`` (Stage 0 dual-read for
    ``~/tendcf-ops``), ``OPS_ROOT/.mysite``, then exactly one qualifying
    ``site-*`` or ``tendcf-public-*`` checkout.
    """

    env = os.environ if environ is None else environ
    raw_explicit = env.get("ANSIBLE_CONFIG", "")
    raw_site_dir_value = env.get("STAYTURGID_SITE_DIR", "")
    _reject_control_chars(raw_explicit, label="ANSIBLE_CONFIG")
    _reject_control_chars(raw_site_dir_value, label="STAYTURGID_SITE_DIR")
    explicit = raw_explicit.strip()
    site_dir_value = raw_site_dir_value.strip()
    slug: str | None = None
    private_dir: Path | None = None
    raw_site_dir: Path
    if explicit:
        try:
            raw_config = expand_user_path(explicit, env, label="ANSIBLE_CONFIG")
        except SiteDiscoveryError as exc:
            raise AnsibleConfigError(str(exc)) from exc
        raw_config = raw_config if raw_config.is_absolute() else (Path.cwd() / raw_config)
        raw_site_dir = raw_config.parent
        config = _safe_resolve(raw_config, label="ANSIBLE_CONFIG")
        source = "ANSIBLE_CONFIG"
        site_dir = config.parent
        slug = extract_tendcf_public_slug(site_dir.name)
    elif site_dir_value:
        try:
            raw_site_dir = expand_user_path(site_dir_value, env, label="STAYTURGID_SITE_DIR")
        except SiteDiscoveryError as exc:
            raise AnsibleConfigError(str(exc)) from exc
        site_dir = _safe_resolve(raw_site_dir, label="STAYTURGID_SITE_DIR")
        config = _safe_resolve(site_dir / "ansible.cfg", label="STAYTURGID_SITE_DIR ansible.cfg")
        source = "STAYTURGID_SITE_DIR"
        slug = extract_tendcf_public_slug(site_dir.name)
    else:
        try:
            selection = resolve_site_selection(env, require_ansible_config=True)
        except SiteDiscoveryError as exc:
            raise AnsibleConfigError(str(exc)) from exc
        raw_site_dir = selection.path
        site_dir = selection.path
        config = _safe_resolve(site_dir / "ansible.cfg", label=f"{selection.source} ansible.cfg")
        source = selection.source
        slug = selection.slug
        private_dir = selection.private_dir

    try:
        reject_private_companion_overlay(raw_site_dir, env)
        if site_dir != raw_site_dir:
            reject_private_companion_overlay(site_dir, env)
    except SiteDiscoveryError as exc:
        raise AnsibleConfigError(str(exc)) from exc

    try:
        config_is_file = config.is_file()
    except OSError as exc:
        raise AnsibleConfigError(
            f"Cannot inspect Ansible config {_sanitize_detail(str(config))}: {_sanitize_detail(str(exc))}"
        ) from exc
    if not config_is_file:
        if source == "ANSIBLE_CONFIG":
            raise AnsibleConfigError(f"ANSIBLE_CONFIG points to a missing file: {config}")
        raise AnsibleConfigError(
            f"Selected {source} Ansible config is missing: {config}. "
            "Set ANSIBLE_CONFIG or STAYTURGID_SITE_DIR to a valid site overlay."
        )

    if private_dir is None:
        try:
            private_dir = ensure_private_companion(env, site_dir=site_dir)
        except SiteDiscoveryError as exc:
            raise AnsibleConfigError(str(exc)) from exc

    inventory_value = _config_value(config, "inventory")
    _reject_control_chars(inventory_value, label="inventory")
    if not inventory_value:
        raise AnsibleConfigError(f"Selected Ansible config has no [defaults] inventory: {config}")
    inventory_values = [item.strip() for item in inventory_value.split(",") if item.strip()]
    if not inventory_values:
        raise AnsibleConfigError(f"Selected Ansible config has no [defaults] inventory: {config}")
    inventories = tuple(
        _safe_resolve(_expand_path(item, base=config.parent, environ=env), label="inventory")
        for item in inventory_values
    )
    # Compatibility for callers that need the site-owned host inventory rather
    # than the full precedence stack: Ansible applies later sources last.
    inventory = inventories[-1]

    collections_value = _config_value(config, "collections_path")
    _reject_control_chars(collections_value, label="collections_path")
    first_collection_path = collections_value.split(os.pathsep, 1)[0].strip() if collections_value else ""
    if first_collection_path:
        collections_path = _safe_resolve(
            _expand_path(first_collection_path, base=config.parent, environ=env),
            label="collections_path",
        )
    else:
        collections_path = _safe_resolve(repo_root / ".ansible" / "collections", label="collections_path")

    context = AnsibleContext(
        config=config,
        inventory=inventory,
        inventories=inventories,
        collections_path=collections_path,
        source=source,
        slug=slug,
        private_dir=private_dir,
    )
    if announce:
        announce_site_selection(
            SiteSelection(path=context.site_dir, source=context.source),
            stream=sys.stderr if announcement_stream is None else announcement_stream,
        )
    return context


def resolved_env(
    repo_root: Path,
    environ: Mapping[str, str] | None = None,
    *,
    context: AnsibleContext | None = None,
) -> dict[str, str]:
    """Return a subprocess environment pinned to the resolved Ansible context.

    Shared by every fleet entry point so no script can silently substitute the
    upstream config for the caller's selected site configuration. A caller that
    already holds the resolved *context* passes it so the selection is neither
    resolved nor announced twice.
    """

    env = dict(os.environ if environ is None else environ)
    if context is None:
        context = resolve_ansible_context(repo_root, env)
    env["ANSIBLE_CONFIG"] = str(context.config)
    env["STAYTURGID_ROOT"] = str(repo_root)
    # Site configs intentionally contain no checkout-specific product paths.
    # Make every product entry point self-contained instead of relying on a
    # particular site justfile to have exported these search paths first.
    product_roles = str((repo_root / "ansible" / "roles").resolve())
    product_collections = (
        str((repo_root / ".ansible" / "collections").resolve()),
        str(repo_root.resolve()),
    )
    configured_roles = env.get("ANSIBLE_ROLES_PATH", "")
    configured_collections = env.get("ANSIBLE_COLLECTIONS_PATH", "")
    env["ANSIBLE_ROLES_PATH"] = os.pathsep.join(
        dict.fromkeys(path for path in (product_roles, *configured_roles.split(os.pathsep)) if path)
    )
    env["ANSIBLE_COLLECTIONS_PATH"] = os.pathsep.join(
        dict.fromkeys(path for path in (*product_collections, *configured_collections.split(os.pathsep)) if path)
    )
    # Real per-task timing (#57) regardless of which site's ansible.cfg is
    # selected — ansible.posix is already a required collection dependency.
    configured_callbacks = env.get("ANSIBLE_CALLBACKS_ENABLED", "")
    env["ANSIBLE_CALLBACKS_ENABLED"] = ",".join(
        dict.fromkeys(name for name in ("ansible.posix.profile_tasks", *configured_callbacks.split(",")) if name)
    )
    # site.yml ends with three localhost plays that each gather facts; smart
    # gathering reuses the first play's facts for the other two within a run
    # (#166). Device plays set gather_facts: false and are unaffected. A
    # caller's ANSIBLE_GATHERING in the environment wins, but this env var
    # beats any `gathering` in the selected ansible.cfg, so a site that wants
    # another mode must set the env var, not the cfg key.
    env.setdefault("ANSIBLE_GATHERING", "smart")
    # macOS aborts a forked Ansible worker that first touches CoreFoundation
    # (lookup('ansible.builtin.url') does, through the system proxy lookup) with
    # "A worker was found in a dead state"; the FIRERPA checksum read hit this
    # on macOS 27 (2026-10-25, SIGABRT "crashed on child side of fork pre-exec").
    # Documented Ansible workaround; no effect on Linux. A caller's value wins.
    env.setdefault("OBJC_DISABLE_INITIALIZE_FORK_SAFETY", "YES")
    return env


def require_limit_hosts(
    context: AnsibleContext,
    limit: str,
    *,
    timeout: float = DEFAULT_LIST_HOSTS_TIMEOUT_SECONDS,
) -> list[str]:
    """Return the hosts the resolved inventory matches for *limit*; never zero.

    A limit that matches no hosts means the wrong configuration was selected
    (or the alias is unknown); succeeding with an empty play would report a
    deploy/verify as green without touching any device.
    """

    if not isinstance(limit, str):
        raise AnsibleConfigError(f"Host limit must be a string, got {type(limit).__name__}")
    _reject_control_chars(limit, label="Host limit")
    if limit.lstrip().startswith("-"):
        raise AnsibleConfigError(
            f"Host limit must not start with '-' (CLI option injection rejected): {_sanitize_detail(limit)}"
        )
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or not (0.0 < float(timeout) <= MAX_SUBPROCESS_TIMEOUT_SECONDS)
    ):
        raise AnsibleConfigError(
            f"Invalid timeout {timeout!r}: must be finite and in (0, {MAX_SUBPROCESS_TIMEOUT_SECONDS}]"
        )
    for path in context.inventory_paths:
        if "\x00" in str(path):
            raise AnsibleConfigError("Selected inventory path contains a NUL byte")

    require_inventory(context)
    try:
        result = subprocess.run(
            ["ansible", "--list-hosts", *context.inventory_args(), limit or "all"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=float(timeout),
            check=False,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        stderr_detail = ""
        if isinstance(exc, subprocess.TimeoutExpired) and exc.stderr:
            raw_err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else str(exc.stderr)
            stderr_detail = _sanitize_detail(raw_err)
        detail = _sanitize_detail(str(exc))
        if stderr_detail:
            detail = f"{detail} ({stderr_detail})"
        raise AnsibleConfigError(
            f"ansible --list-hosts failed for limit '{limit}' using {context.source} config {context.config}: {detail}"
        ) from exc

    if type(result.returncode) is not int or result.returncode != 0:
        raw_stderr = result.stderr if isinstance(result.stderr, str) else ""
        err_detail = _sanitize_detail(raw_stderr)
        if type(result.returncode) is not int and not err_detail:
            err_detail = f"invalid return code {result.returncode!r}"
        raise AnsibleConfigError(
            f"ansible --list-hosts failed for limit '{limit}' using {context.source} "
            f"config {context.config}:\n{err_detail}"
        )
    stdout = result.stdout if isinstance(result.stdout, str) else ""
    hosts = [line.strip() for line in stdout.splitlines() if line.strip() and not line.lstrip().startswith("hosts (")]
    if not hosts:
        raise AnsibleConfigError(
            f"Limit '{limit}' matches zero hosts in the inventory selected by "
            f"{context.source} config {context.config} "
            f"(inventories {', '.join(str(path) for path in context.inventory_paths)}). "
            "Check the host alias or point ANSIBLE_CONFIG/STAYTURGID_SITE_DIR at the "
            "intended site overlay."
        )
    return hosts


def require_inventory(context: AnsibleContext) -> None:
    """Fail before a real invocation when the selected inventory is absent."""

    missing = [path for path in context.inventory_paths if not path.exists()]
    if not missing:
        return
    raise AnsibleConfigError(
        f"Selected {context.source} config {context.config} refers to missing inventory "
        f"{', '.join(str(path) for path in missing)}. Live deploys require a site overlay; set ANSIBLE_CONFIG "
        "or STAYTURGID_SITE_DIR."
    )


def require_fresh_checkout(repo_root: Path, environ: Mapping[str, str] | None = None) -> None:
    """Fail before a real invocation when this product checkout is stale or dirty.

    A reference checkout like ``main/stayturgid`` (and its sibling product/site
    checkouts under the same worktree layout) is meant to be a pure, current
    mirror of ``origin/master`` — every live-apply
    ``just`` recipe reads its source of truth from whatever's on disk here.
    A stale or dirty checkout doesn't fail loudly; it just silently applies
    old (or locally-edited, uncommitted) content while everything looks like
    it worked. Confirmed real 2026-08-02: two fixes (hermes-gateway,
    fire-help) were merged upstream and appeared deployed — `ansible` ran,
    reported success, changed nothing — because this checkout was 10 commits
    behind `origin/master` and nobody had a way to notice short of manually
    diffing rendered output against what the source actually said.

    Set STAYTURGID_SKIP_FRESHNESS_CHECK=1 to bypass (e.g. intentionally
    testing against a pinned older commit). Network failures during the
    `git fetch` fail *open* (warn, don't block) rather than stranding offline
    use — staleness can't be verified without network, but that's a
    different, lower-stakes failure mode than a checkout silently going
    stale for weeks with the operator none the wiser.

    Skipped entirely under CI (``CI`` env var truthy, the standard convention
    set by GitHub Actions and effectively every other CI provider): a CI
    checkout is always exactly the PR's own content, freshly cloned for this
    run — "N commits behind origin/master" there just means master moved on
    since the PR branched, which is normal and not the failure mode this
    guards against. Confirmed real: this check initially broke CI's own
    `--syntax-check` runs, which route through the same ansible_exec.py
    chokepoint as genuine live-applies.
    """

    repo_root_str = str(repo_root)
    if "\x00" in repo_root_str:
        raise AnsibleConfigError("Repository root path contains a NUL byte")
    safe_repo_root = _sanitize_detail(repo_root_str)

    env = os.environ if environ is None else environ
    if env.get("STAYTURGID_SKIP_FRESHNESS_CHECK", "").strip() == "1":
        return
    if env.get("CI", "").strip().lower() in ("1", "true"):
        return

    def _git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", repo_root_str, *args],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=_GIT_TIMEOUT_SECONDS,
            check=False,
        )

    def _warn_git_failure(action: str, detail: str) -> None:
        print(
            f"WARNING: could not {action} for {safe_repo_root} ({detail or 'unknown error'}) "
            "— proceeding without the check.",
            file=sys.stderr,
        )

    def _proc_err_detail(proc: subprocess.CompletedProcess[str]) -> str:
        raw_err = proc.stderr if isinstance(proc.stderr, str) else ""
        sanitized = _sanitize_detail(raw_err)
        if sanitized:
            return sanitized
        if type(proc.returncode) is not int:
            return f"invalid return code {proc.returncode!r}"
        return "unknown error"

    if not (repo_root / ".git").exists():
        return  # Not a git checkout (e.g. an extracted tarball) — nothing to check.

    try:
        fetch = _git("fetch", "origin", "master", "--quiet")
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        _warn_git_failure("fetch origin/master to check staleness", _sanitize_detail(str(exc)))
        return
    if type(fetch.returncode) is not int or fetch.returncode != 0:
        _warn_git_failure("fetch origin/master to check staleness", _proc_err_detail(fetch))
        return

    try:
        behind = _git("rev-list", "--count", "HEAD..origin/master")
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        _warn_git_failure("check staleness via git rev-list", _sanitize_detail(str(exc)))
    else:
        if type(behind.returncode) is not int or behind.returncode != 0:
            _warn_git_failure("check staleness via git rev-list", _proc_err_detail(behind))
        else:
            behind_out = behind.stdout.strip() if isinstance(behind.stdout, str) else ""
            if behind_out.isascii() and behind_out.isdigit() and int(behind_out) > 0:
                raise AnsibleConfigError(
                    f"{repo_root} is {behind_out} commit(s) behind origin/master. Live-apply recipes read their "
                    "source of truth from this checkout — a stale one silently re-applies old config "
                    "instead of what you think you're deploying (this exact failure mode already caused "
                    "a real incident, see require_fresh_checkout()'s docstring). Sync first:\n"
                    f"  cd {repo_root} && git fetch origin master && git reset --hard origin/master\n"
                    "Set STAYTURGID_SKIP_FRESHNESS_CHECK=1 to bypass intentionally."
                )

    try:
        status = _git("status", "--porcelain")
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        _warn_git_failure("check uncommitted changes via git status", _sanitize_detail(str(exc)))
    else:
        if type(status.returncode) is not int or status.returncode != 0:
            _warn_git_failure("check uncommitted changes via git status", _proc_err_detail(status))
        else:
            status_out = status.stdout if isinstance(status.stdout, str) else ""
            if status_out.strip():
                raise AnsibleConfigError(
                    f"{repo_root} has uncommitted changes. This checkout should normally be a pure "
                    "mirror of origin/master — live-apply recipes will read your local edits as if "
                    "they were the real deployed source, which is almost never what you want here. "
                    "Commit/push from a task workspace instead (see AGENTS.md), or stash if this is "
                    "a mistake:\n"
                    f"  cd {repo_root} && git stash\n"
                    "Set STAYTURGID_SKIP_FRESHNESS_CHECK=1 to bypass intentionally."
                )
