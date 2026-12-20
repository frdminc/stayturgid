#!/usr/bin/env python3
"""Validate the stayturgid site identity and check for configuration drift.

Operators: run after editing site inventory or before any fleet deploy to catch
divergence between declared and hard-coded identity.

Inventory resolution reuses ``control/lib/ansible_context.py``:

* ``ANSIBLE_CONFIG`` wins when set
* else ``STAYTURGID_SITE_DIR``, then ``OPS_ROOT/.mysite``, then a single
  discovered ``site-*`` overlay under ``OPS_ROOT`` (default ``~/ops``),
  excluding ``site-private``
* else the upstream generic/example inventory (identity checks only)

When the active configuration's directory carries
``registry/identity-patterns.yml`` (a site-private list of denylist regexes,
e.g. the operator's LAN/tailnet ranges), those patterns are merged into the
drift scan so near-miss identity (historical or alternate addresses not in
the live inventory) also hard-fails.

    python3 control/bin/validate_site_identity.py
    python3 control/bin/validate_site_identity.py --check-drift
    python3 control/bin/validate_site_identity.py --check-secrets
    python3 control/bin/validate_site_identity.py --host oneui-device
    python3 control/bin/validate_site_identity.py --json

Exit codes:
    0   All checks passed.
    1   One or more violations found.
    2   Configuration / environment error (missing inventory, binary, etc.).
"""

from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path

# ---------------------------------------------------------------------------
# Safety limits & sanitization helpers
# ---------------------------------------------------------------------------

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_MAX_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB
_MAX_OVERLAY_PATTERNS = 500
_MAX_PATTERN_LENGTH = 512

_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _has_unsafe_chars(text: str) -> bool:
    """Return True if *text* contains NUL, control, format/bidi, surrogate, or line/para separator chars."""
    return any(unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES for ch in text)


def _sanitize_text(text: str) -> str:
    """Strip ANSI CSI sequences and Cc/Cf/Cs/Zl/Zp characters without altering normal text."""
    cleaned = _ANSI_CSI_RE.sub("", text)
    return "".join(ch for ch in cleaned if unicodedata.category(ch) not in _UNSAFE_UNICODE_CATEGORIES)


def _read_regular_text(
    path: Path,
    *,
    max_bytes: int = _MAX_FILE_BYTES,
    errors: str = "strict",
) -> str:
    """Read UTF-8 text from a bounded regular file without following symlinks or blocking on FIFOs."""
    if max_bytes < 0:
        raise ValueError(f"max_bytes must be non-negative: {max_bytes}")
    lst = os.lstat(path)
    if stat.S_ISLNK(lst.st_mode):
        raise OSError(errno.ELOOP, f"Refusing symlink: {path}")
    if not stat.S_ISREG(lst.st_mode):
        raise OSError(errno.EINVAL, f"Not a regular file: {path}")
    if lst.st_size > max_bytes:
        raise ValueError(f"File exceeds {max_bytes} byte limit: {path}")

    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Not a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"File exceeds {max_bytes} byte limit: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"File exceeds {max_bytes} byte limit: {path}")
            chunks.append(chunk)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    return b"".join(chunks).decode("utf-8", errors=errors)


# ---------------------------------------------------------------------------
# Repo root discovery (same logic as site_identity.py — no shared import needed)
# ---------------------------------------------------------------------------

_HERE = Path(__file__).resolve().parent


def _find_repo_root() -> Path:
    p = _HERE
    while p != p.parent:
        if (p / "device" / "termux").is_dir() and (p / "control" / "lib").is_dir():
            return p
        p = p.parent
    raise RuntimeError(f"Cannot find repo root (walked up from {_HERE})")


# ---------------------------------------------------------------------------
# Load site_identity from sibling lib/
# ---------------------------------------------------------------------------


def _load_si():
    root = _find_repo_root()
    lib = root / "control" / "lib"
    if str(lib) not in sys.path:
        sys.path.insert(0, str(lib))
    import site_identity as _si

    return _si


# ---------------------------------------------------------------------------
# Generic fixture recognition (multi-site-topology §4.1 + RFC 5737)
# ---------------------------------------------------------------------------

# Platform-describing example aliases — intentional in generic docs/tools.
_GENERIC_ALIASES = frozenset(
    {
        "oneui-device",
        "stock-android-device",
        "fireos-device",
    }
)

_GENERIC_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",  # TEST-NET-1
        "198.51.100.0/24",  # TEST-NET-2
        "203.0.113.0/24",  # TEST-NET-3
        "100.0.0.0/24",  # example Tailscale range used in §4.1
    )
)


def is_generic_fixture(value: str) -> bool:
    """Return True when *value* is reserved documentation/example identity."""
    if not value or value == "-":
        return True
    if value in _GENERIC_ALIASES:
        return True
    if value.startswith("EXAMPLE-") or value.startswith("example-"):
        return True
    if value.startswith("+1555"):
        return True
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(addr in net for net in _GENERIC_NETWORKS)


# ---------------------------------------------------------------------------
# Drift scanner
# ---------------------------------------------------------------------------

# File extensions to scan for hardcoded literals
_SCAN_EXTS = {".py", ".sh", ".yml", ".yaml", ".json", ".toml", ".j2", ".conf", ".cfg", ".cf"}

# Paths to skip entirely (relative to repo root); exact prefix match
_SKIP_PREFIXES = (
    "ansible/inventory/",  # SSOT — literals here are correct
    "tests/",  # test fixtures intentionally use literals
    "docs/",  # documentation (historical banners / architecture examples)
    "examples/",  # example configs
    ".ansible/",  # downloaded collections
    "node_modules/",
    ".venv",
    "__pycache__",
    ".git/",
)

# Also skip files whose name matches these patterns
_SKIP_FILENAME_RE = re.compile(r"(session-.*\.md|devices\.conf\.example|hosts\.yml\.example)$")


def _should_skip(rel: str) -> bool:
    if any(rel.startswith(p) for p in _SKIP_PREFIXES):
        return True
    return bool(_SKIP_FILENAME_RE.search(rel))


# ---------------------------------------------------------------------------
# Site-overlay denylist patterns (registry/identity-patterns.yml)
# ---------------------------------------------------------------------------

# Matches "- <regex>" YAML list items (optionally quoted) under `patterns:`.
_PATTERN_LINE_RE = re.compile(r"^\s*-\s+(?P<item>.+?)\s*$")


def _parse_identity_patterns(text: str) -> list[str]:
    """Parse the site overlay's ``identity-patterns.yml`` (flat regex list).

    Deliberately minimal YAML: comments, a ``patterns:`` key, and one quoted
    regex per ``- `` list item. Site subnets never belong in this public
    validator, so the denylist itself lives in the private overlay repo.
    """
    patterns: list[str] = []
    in_list = False
    for raw in text.split("\n"):
        if raw.endswith("\r"):
            raw = raw[:-1]
        line = raw.split("#", 1)[0].rstrip() if not raw.lstrip().startswith("-") else raw.rstrip()
        if not line.strip():
            continue
        if line.strip() == "patterns:":
            in_list = True
            continue
        match = _PATTERN_LINE_RE.match(line)
        if in_list and match:
            item = match.group("item").strip()
            if (item.startswith("'") and item.endswith("'")) or (item.startswith('"') and item.endswith('"')):
                item = item[1:-1]
            if item:
                if len(patterns) >= _MAX_OVERLAY_PATTERNS:
                    raise ValueError(f"Too many overlay patterns (limit {_MAX_OVERLAY_PATTERNS})")
                patterns.append(item)
        elif in_list:
            in_list = False
    return patterns


def load_overlay_patterns(root: Path) -> list[tuple[str, str]]:
    """Return (regex, description) denylist pairs from the active overlay.

    The overlay is active when the resolved Ansible config's directory holds
    ``registry/identity-patterns.yml``; without an overlay (or without the
    file) the scan runs on inventory-derived patterns only.

    Raises ``ValueError`` when the file is unsafe, exceeds limits, contains
    disallowed control/format characters, or contains a regex that does not
    compile.
    """
    lib = root / "control" / "lib"
    if str(lib) not in sys.path:
        sys.path.insert(0, str(lib))
    import ansible_context as ac

    try:
        context = ac.resolve_ansible_context(root)
    except ac.AnsibleConfigError as exc:
        if (
            os.environ.get("ANSIBLE_CONFIG", "").strip()
            or "TENDCF_SITE" in os.environ
            or "TENDCF_OPS_ROOT" in os.environ
        ):
            raise ValueError(
                f"Explicit site selector failed while loading overlay patterns: {_sanitize_text(str(exc))}"
            ) from exc
        return []
    patterns_file = context.config.parent / "registry" / "identity-patterns.yml"
    safe_file = _sanitize_text(str(patterns_file))
    try:
        lst = os.lstat(patterns_file)
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError as exc:
        raise ValueError(f"Cannot inspect {safe_file}: {_sanitize_text(str(exc))}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"Refusing symlinked overlay patterns file: {safe_file}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing non-regular overlay patterns file: {safe_file}")
    try:
        text = _read_regular_text(patterns_file, max_bytes=_MAX_FILE_BYTES, errors="strict")
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot read {safe_file}: {_sanitize_text(str(exc))}") from exc

    try:
        parsed_patterns = _parse_identity_patterns(text)
    except ValueError as exc:
        raise ValueError(f"Invalid overlay patterns in {safe_file}: {_sanitize_text(str(exc))}") from exc

    if len(parsed_patterns) > _MAX_OVERLAY_PATTERNS:
        raise ValueError(f"Too many overlay patterns in {safe_file} (limit {_MAX_OVERLAY_PATTERNS})")

    pairs: list[tuple[str, str]] = []
    for pattern in parsed_patterns:
        if len(pattern) > _MAX_PATTERN_LENGTH:
            raise ValueError(f"Overlay pattern exceeds {_MAX_PATTERN_LENGTH} characters in {safe_file}")
        if _has_unsafe_chars(pattern):
            raise ValueError(f"Overlay pattern contains disallowed control/format characters in {safe_file}")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(
                f"Invalid regex in {safe_file}: {_sanitize_text(repr(pattern))} ({_sanitize_text(str(exc))})"
            ) from exc
        pairs.append((pattern, f"site denylist pattern '{pattern}' ({patterns_file.name})"))
    return pairs


def _build_drift_patterns(site) -> list[tuple[str, str]]:
    """Return (pattern, description) pairs for every non-generic production literal."""
    patterns: list[tuple[str, str]] = []

    for alias, dev in site.devices.items():
        # Device alias as a standalone word (not part of e.g. "s24ultra")
        if not is_generic_fixture(alias):
            patterns.append((rf"\b{re.escape(alias)}\b", f"device alias '{alias}'"))

        # Tailscale / management IP
        if dev.ansible_host and dev.ansible_host != "-" and not is_generic_fixture(dev.ansible_host):
            ip_esc = re.escape(dev.ansible_host)
            patterns.append((ip_esc, f"ansible_host IP '{dev.ansible_host}' ({alias})"))

        # USB serial
        if dev.device_usb_serial and dev.device_usb_serial != "-" and not is_generic_fixture(dev.device_usb_serial):
            patterns.append(
                (
                    re.escape(dev.device_usb_serial),
                    f"USB serial '{dev.device_usb_serial}' ({alias})",
                )
            )

        # LAN IP
        if dev.device_lan_ip and dev.device_lan_ip != "-" and not is_generic_fixture(dev.device_lan_ip):
            ip_esc = re.escape(dev.device_lan_ip)
            patterns.append((ip_esc, f"LAN IP '{dev.device_lan_ip}' ({alias})"))

        # Phone number
        if (
            dev.device_phone_number
            and dev.device_phone_number != "-"
            and not is_generic_fixture(dev.device_phone_number)
        ):
            patterns.append((re.escape(dev.device_phone_number), f"phone number '{dev.device_phone_number}' ({alias})"))

    # Control node
    cn = site.control_node
    if cn.lan_ip and not is_generic_fixture(cn.lan_ip):
        patterns.append((re.escape(cn.lan_ip), f"control node LAN IP '{cn.lan_ip}'"))
    if cn.tailscale_ip and not is_generic_fixture(cn.tailscale_ip):
        patterns.append((re.escape(cn.tailscale_ip), f"control node Tailscale IP '{cn.tailscale_ip}'"))

    return patterns


def _safe_repo_file(root: Path, root_resolved: Path, rel: str) -> Path | None:
    """Resolve a relative repo path safely, rejecting traversal, unsafe chars, symlinks, and non-regular files."""
    if not rel or _has_unsafe_chars(rel):
        return None
    if rel.startswith(("/", "\\")) or ".." in rel.replace("\\", "/").split("/"):
        return None
    rel_path = Path(rel)
    if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
        return None
    cur = root
    st: os.stat_result | None = None
    for part in rel_path.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode):
            return None
    if st is None or not stat.S_ISREG(st.st_mode):
        return None
    try:
        resolved = cur.resolve(strict=True)
        resolved.relative_to(root_resolved)
    except (OSError, ValueError, RuntimeError):
        return None
    return cur


def _walk_drift_files(root: Path, root_resolved: Path) -> list[tuple[str, Path]]:
    """Walk *root* without following symlinks and return safe (rel, path) candidates."""
    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dir_path = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            child = dir_path / dname
            try:
                rel_dir = child.relative_to(root).as_posix() + "/"
            except ValueError:
                continue
            if _should_skip(rel_dir):
                continue
            try:
                if stat.S_ISLNK(os.lstat(child).st_mode):
                    continue
            except OSError:
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            child = dir_path / fname
            if child.suffix not in _SCAN_EXTS:
                continue
            try:
                rel = child.relative_to(root).as_posix()
            except ValueError:
                continue
            if _should_skip(rel):
                continue
            safe = _safe_repo_file(root, root_resolved, rel)
            if safe is not None:
                entries.append((rel, safe))
    return entries


def check_drift(site, root: Path, extra_patterns: list[tuple[str, str]] | None = None) -> list[dict]:
    """Scan tracked source files for hardcoded production literals.

    ``extra_patterns`` carries the site overlay's denylist regexes (see
    :func:`load_overlay_patterns`).

    Returns a list of violation dicts:
        {file, line, pattern_desc, excerpt}
    """
    patterns = _build_drift_patterns(site) + list(extra_patterns or [])
    compiled: list[tuple[re.Pattern[str], str]] = []
    for pat, desc in patterns:
        try:
            compiled.append((re.compile(pat), desc))
        except re.error as exc:
            raise ValueError(f"Invalid drift pattern {_sanitize_text(repr(pat))}: {_sanitize_text(str(exc))}") from exc
    if not compiled:
        return []
    try:
        root_resolved = root.resolve(strict=True)
    except (OSError, RuntimeError):
        return []
    violations: list[dict] = []

    # Use git ls-files for tracked files only (fast, honours .gitignore)
    import subprocess

    try:
        result = subprocess.run(
            ["git", "ls-files"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30.0,
            cwd=root,
            check=False,
        )
        raw_rc: object = result.returncode
        raw_stdout: object = result.stdout
        ls_ok = type(raw_rc) is int and raw_rc == 0
        stdout = raw_stdout if isinstance(raw_stdout, str) else ""
    except (OSError, ValueError, subprocess.SubprocessError):
        ls_ok = False
        stdout = ""

    if not ls_ok:
        # Fallback: walk the tree without following symlinks
        candidates = _walk_drift_files(root, root_resolved)
    else:
        candidates = []
        for raw in stdout.split("\n"):
            if raw.endswith("\r"):
                raw = raw[:-1]
            rel = raw.strip()
            if not rel or Path(rel).suffix not in _SCAN_EXTS or _should_skip(rel):
                continue
            safe = _safe_repo_file(root, root_resolved, rel)
            if safe is not None:
                candidates.append((rel, safe))

    for rel, fpath in candidates:
        try:
            text = _read_regular_text(fpath, max_bytes=_MAX_FILE_BYTES, errors="replace")
        except (OSError, ValueError):
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rx, desc in compiled:
                if rx.search(line):
                    violations.append(
                        {
                            "file": _sanitize_text(rel),
                            "line": lineno,
                            "pattern": desc,
                            "excerpt": _sanitize_text(line).strip()[:120],
                        }
                    )
                    break  # one violation per line is enough

    return violations


# ---------------------------------------------------------------------------
# Secrets scanner
# ---------------------------------------------------------------------------

# Patterns that suggest a secret leaked into the inventory
_SECRET_RE = re.compile(
    r"""
    # Telegram bot token
    \d{8,10}:[A-Za-z0-9_-]{35,}
    |
    # Generic long base64/hex blob (40+ chars)
    (?<![/\w])[A-Za-z0-9+/]{40,}={0,2}(?![/\w])
    |
    # SSH private key header
    -----BEGIN\s+(?:RSA|EC|OPENSSH)\s+PRIVATE\s+KEY-----
    """,
    re.VERBOSE,
)

# Lines in the inventory that are expected to contain long-ish strings
_ALLOW_LINE_RE = re.compile(
    r"""
    ansible_ssh_public_key      # public key — OK
    | device_label              # human label
    | device_usb_serial         # serial numbers, not secrets
    | stayturgid_automation_mode
    """,
    re.VERBOSE,
)


def _scan_secret_file(inventory_path: Path) -> list[dict]:
    safe_path = _sanitize_text(str(inventory_path))
    try:
        text = _read_regular_text(inventory_path, max_bytes=_MAX_FILE_BYTES, errors="replace")
    except (OSError, ValueError) as exc:
        return [{"file": safe_path, "line": 0, "excerpt": _sanitize_text(str(exc))}]

    findings: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if _ALLOW_LINE_RE.search(line):
            continue
        if _SECRET_RE.search(line):
            findings.append(
                {
                    "file": safe_path,
                    "line": lineno,
                    "excerpt": _sanitize_text(line).strip()[:120],
                }
            )
    return findings


def check_secrets(inventory_path: Path) -> list[dict]:
    """Scan an inventory YAML file or directory for secret-shaped strings.

    Returns a list of finding dicts: {file, line, excerpt}
    """
    safe_path = _sanitize_text(str(inventory_path))
    try:
        st = os.lstat(inventory_path)
    except OSError as exc:
        return [{"file": safe_path, "line": 0, "excerpt": _sanitize_text(str(exc))}]

    if stat.S_ISLNK(st.st_mode):
        return [{"file": safe_path, "line": 0, "excerpt": "Refusing symlinked inventory path"}]

    if stat.S_ISDIR(st.st_mode):
        findings: list[dict] = []
        for dirpath, dirnames, filenames in os.walk(inventory_path, followlinks=False):
            dir_path = Path(dirpath)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                child = dir_path / dname
                try:
                    dst = os.lstat(child)
                except OSError:
                    continue
                if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs
            for fname in sorted(filenames):
                child = dir_path / fname
                if child.suffix not in {".yml", ".yaml"}:
                    continue
                try:
                    fst = os.lstat(child)
                except OSError:
                    continue
                if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                    continue
                findings.extend(_scan_secret_file(child))
        return findings

    if not stat.S_ISREG(st.st_mode):
        return [{"file": safe_path, "line": 0, "excerpt": "Refusing non-regular inventory path"}]

    return _scan_secret_file(inventory_path)


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def _print_site_summary(site, host_filter: str | None) -> None:
    devices = {host_filter: site.devices[host_filter]} if host_filter else site.devices
    print(f"Site identity — {len(site.devices)} device(s) declared\n")
    for alias, dev in sorted(devices.items()):
        print(f"  {alias}")
        print(f"    ansible_host          : {dev.ansible_host}")
        print(f"    ansible_port          : {dev.ansible_port}")
        print(f"    ansible_user          : {dev.ansible_user}")
        print(f"    device_label          : {dev.device_label}")
        print(f"    device_usb_serial     : {dev.device_usb_serial}")
        print(f"    device_lan_ip         : {dev.device_lan_ip}")
        print(f"    device_phone_number   : {dev.device_phone_number}")
        print(f"    automation_mode       : {dev.stayturgid_automation_mode}")
    cn = site.control_node
    print("\n  control_node")
    print(f"    ssh_user              : {cn.ssh_user}")
    print(f"    lan_ip                : {cn.lan_ip}")
    print(f"    tailscale_ip          : {cn.tailscale_ip}")
    print()


def _print_drift(violations: list[dict], json_out: bool) -> None:
    if json_out:
        return  # handled by caller
    if not violations:
        print("drift: OK — no hardcoded production literals found in source")
        return
    print(f"drift: FAIL — {len(violations)} violation(s) found\n")
    for v in violations:
        print(f"  {v['file']}:{v['line']}  [{v['pattern']}]")
        print(f"    {v['excerpt']}")
    print()


def _print_secrets(findings: list[dict], json_out: bool) -> None:
    if json_out:
        return
    if not findings:
        print("secrets: OK — no secret-shaped strings in inventory")
        return
    print(f"secrets: FAIL — {len(findings)} potential secret(s) in inventory\n")
    for f in findings:
        print(f"  {f['file']}:{f['line']}")
        print(f"    {f['excerpt']}")
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _run_main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--host",
        metavar="ALIAS",
        help="Print identity for a single host alias and exit 0.",
    )
    parser.add_argument(
        "--check-drift",
        action="store_true",
        help="Scan tracked source files for hardcoded production literals.",
    )
    parser.add_argument(
        "--check-secrets",
        action="store_true",
        help="Scan inventory for secret-shaped strings.",
    )
    parser.add_argument(
        "--force-refresh",
        action="store_true",
        help="Bypass the identity cache and re-run ansible-inventory.",
    )
    parser.add_argument(
        "--warn-only",
        action="store_true",
        help="Print violations but always exit 0 (advisory / migration mode).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_out",
        help="Emit all output as a JSON object.",
    )
    args = parser.parse_args()

    if args.host is not None and (not args.host or args.host != args.host.strip() or _has_unsafe_chars(args.host)):
        print(
            f"ERROR: invalid host alias '{_sanitize_text(args.host)}'",
            file=sys.stderr,
        )
        return 2

    try:
        root = _find_repo_root()
    except RuntimeError as exc:
        print(f"ERROR: {_sanitize_text(str(exc))}", file=sys.stderr)
        return 2

    si = _load_si()

    # ---- Resolve inventory via shared Ansible context ----
    try:
        inventory_paths = si.resolve_inventory_paths(repo_root=root)
    except FileNotFoundError as exc:
        print(f"ERROR: {_sanitize_text(str(exc))}", file=sys.stderr)
        if args.warn_only:
            print("identity: WARN — inventory is unavailable (warn-only mode)")
            return 0
        return 2
    if not inventory_paths:
        print("ERROR: no inventory paths resolved", file=sys.stderr)
        if args.warn_only:
            print("identity: WARN — inventory is unavailable (warn-only mode)")
            return 0
        return 2
    inventory_path = inventory_paths[-1]

    # ---- Load site identity ----
    try:
        site = si.load_site_identity(
            force_refresh=args.force_refresh,
            repo_root=root,
        )
    except FileNotFoundError as exc:
        print(f"ERROR: {_sanitize_text(str(exc))}", file=sys.stderr)
        if args.warn_only:
            print("identity: WARN — inventory is unavailable (warn-only mode)")
            return 0
        return 2
    except RuntimeError as exc:
        print(f"ERROR: {_sanitize_text(str(exc))}", file=sys.stderr)
        if args.warn_only:
            print("identity: WARN — inventory could not be loaded (warn-only mode)")
            return 0
        return 2
    except ValueError as exc:
        print(f"INVALID inventory: {_sanitize_text(str(exc))}", file=sys.stderr)
        if args.warn_only:
            print("identity: WARN — inventory is incomplete (warn-only mode)")
            return 0
        return 1

    # ---- Single host mode ----
    if args.host is not None:
        if args.host not in site.devices:
            known = ", ".join(sorted(site.devices.keys()))
            print(
                f"ERROR: unknown host '{_sanitize_text(args.host)}'. Known: {_sanitize_text(known)}",
                file=sys.stderr,
            )
            return 2
        if args.json_out:
            from dataclasses import asdict

            print(json.dumps(asdict(site.devices[args.host]), indent=2, allow_nan=False))
        else:
            _print_site_summary(site, args.host)
        return 0

    # ---- Default: print validated site summary ----
    exit_code = 0
    drift_violations: list[dict] = []
    secret_findings: list[dict] = []

    if args.check_drift:
        try:
            overlay_patterns = load_overlay_patterns(root)
        except ValueError as exc:
            print(f"ERROR: {_sanitize_text(str(exc))}", file=sys.stderr)
            return 2
        drift_violations = check_drift(site, root, overlay_patterns)
        if drift_violations:
            exit_code = 1

    if args.check_secrets:
        for p in inventory_paths:
            secret_findings.extend(check_secrets(p))
        if secret_findings:
            exit_code = 1

    if args.json_out:
        from dataclasses import asdict

        output = {
            "valid": exit_code == 0,
            "warn_only": args.warn_only,
            "inventory_path": str(inventory_path),
            "site": {
                "devices": {a: asdict(d) for a, d in site.devices.items()},
                "control_node": asdict(site.control_node),
                "telegram_allowed_users": list(site.telegram_allowed_users),
                "telegram_home_channel": site.telegram_home_channel,
            },
        }
        if args.check_drift:
            output["drift_violations"] = drift_violations
        if args.check_secrets:
            output["secret_findings"] = secret_findings
        print(json.dumps(output, indent=2, allow_nan=False))
        return 0 if args.warn_only else exit_code

    # Human-readable output
    print(f"inventory: {inventory_path}")
    _print_site_summary(site, None)
    if args.check_drift:
        _print_drift(drift_violations, args.json_out)
    if args.check_secrets:
        _print_secrets(secret_findings, args.json_out)

    if exit_code == 0 and not args.check_drift and not args.check_secrets:
        print("identity: OK — inventory is valid and complete")

    if exit_code != 0 and args.warn_only:
        n = len(drift_violations) + len(secret_findings)
        print(f"identity: WARN — {n} violation(s) found (warn-only mode; run without --warn-only for hard exit)")
        return 0

    return exit_code


def main() -> int:
    try:
        return _run_main()
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        print(f"ERROR: {_sanitize_text(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
