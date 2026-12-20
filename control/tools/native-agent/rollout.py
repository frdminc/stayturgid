#!/usr/bin/env python3
"""Roll out stayturgid native-agent to one or more fleet hosts.

Steps per host (when adb-reachable):
  1. adb install -r debug APK
  2. grant_shizuku.py (pm grant + conditional Shizuku server restart)
  3. start_agent.py (headless PeerStartReceiver → HostService)

Usage:
  ./rollout.py                     # all eligible inventory hosts
  ./rollout.py device1 device2     # explicit aliases (offline override)
  ./rollout.py --serial 100.x:5555 # raw serial only
"""

from __future__ import annotations

import argparse
import errno
import ipaddress
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "control" / "lib"))
import stayturgid_device as dev  # noqa: E402

from control.lib.fleet_targets import resolve_hosts  # noqa: E402

APK = REPO / "device" / "native-agent" / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
GRANT = REPO / "control" / "tools" / "native-agent" / "grant_shizuku.py"
START = REPO / "control" / "tools" / "native-agent" / "start_agent.py"
PKG = "org.stayturgid.agent.debug"
# Debug and release build under different applicationIds, so both can install
# side by side and each runs its own foreground service ("duplicate agent").
# There must only ever be one agent per device — see enforce_single_variant().
PKG_VARIANTS = ("org.stayturgid.agent", "org.stayturgid.agent.debug")

_MAX_IDENT_LEN = 256
_MAX_PKG_LEN = 128
_MAX_PID_DIGITS = 10
_MAX_PIDS = 64
_MAX_PID_TOKENS = 1024
_MAX_DIAG_CMD_LEN = 200
_BUILD_TIMEOUT_SECONDS = 600
_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
# Pure-ASCII allowlists enforce no NUL, no whitespace, no shell metacharacters,
# no leading '-', and no Cc/Cf/Cs/Zl/Zp characters.
_IDENT_RE = re.compile(r"^[A-Za-z0-9._:][A-Za-z0-9._:-]*\Z")
_PKG_RE = re.compile(r"^[A-Za-z0-9._]+\Z")
_NON_WS_RE = re.compile(r"\S+")
_ANSI_DCS_RE = re.compile(r"(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[\s\S]*?(?:\x1b\\|\x9c|\x07|\Z)")
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[\s\S]*?(?:\x07|\x1b\\|\x9c|\Z)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b(?:[@-Z\\-_]|[ -/]+[0-~]|[0-?]|c)|\x1b")
_URL_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s?#]+)")
_DARWIN_SYSTEM_SYMLINKS = frozenset({"var", "tmp", "etc"})


def _redact_url_creds(match: re.Match[str]) -> str:
    scheme = match.group(1)
    rest = match.group(2)
    if "@" not in rest:
        return match.group(0)
    first_slash = rest.find("/")
    authority = rest if first_slash == -1 else rest[:first_slash]
    if "@" in authority:
        last_at = authority.rfind("@")
        return f"{scheme}***@{rest[last_at + 1 :]}"
    if ":" in authority:
        at_idx = rest.find("@")
        if at_idx > 0 and rest[at_idx - 1] != "/":
            return f"{scheme}***@{rest[at_idx + 1 :]}"
    return match.group(0)


def _sanitize_text(text: object) -> str:
    """Strip ANSI escapes, unsafe Unicode categories, and URL credentials."""
    if text is None:
        return ""
    if isinstance(text, bytes):
        value = text.decode("utf-8", errors="replace")
    else:
        value = str(text)
    value = value.replace("\r\n", "\n")
    value = _ANSI_DCS_RE.sub("", value)
    value = _ANSI_OSC_RE.sub("", value)
    value = _ANSI_CSI_RE.sub("", value)
    value = _ANSI_ESC_RE.sub("", value)
    value = "".join(ch for ch in value if ch == "\n" or unicodedata.category(ch) not in _BAD_UNICODE_CATEGORIES)
    return _URL_RE.sub(_redact_url_creds, value)


def _validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a positive finite number")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout must be a positive finite number") from exc
    if not math.isfinite(value) or value <= 0:
        raise ValueError("timeout must be a positive finite number")
    return value


def _validate_ident(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    if len(value) > _MAX_IDENT_LEN:
        raise ValueError(f"{name} exceeds maximum length ({_MAX_IDENT_LEN})")
    if value.startswith("-") or ".." in value or not _IDENT_RE.fullmatch(value):
        raise ValueError(f"invalid {name}: {_sanitize_text(value)[:64]!r}")
    return value


def _validate_package(value: object, name: str = "package") -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    if len(value) > _MAX_PKG_LEN:
        raise ValueError(f"{name} exceeds maximum length ({_MAX_PKG_LEN})")
    if value.startswith("-") or ".." in value or not _PKG_RE.fullmatch(value):
        raise ValueError(f"invalid {name}: {_sanitize_text(value)[:64]!r}")
    return value


def _format_error(exc: BaseException) -> str:
    if isinstance(exc, subprocess.TimeoutExpired):
        if isinstance(exc.cmd, (list, tuple)):
            raw_cmd = " ".join(
                part.decode("utf-8", "replace") if isinstance(part, bytes) else str(part) for part in exc.cmd
            )
        elif isinstance(exc.cmd, bytes):
            raw_cmd = exc.cmd.decode("utf-8", "replace")
        else:
            raw_cmd = str(exc.cmd)
        cmd_desc = _sanitize_text(raw_cmd)[:_MAX_DIAG_CMD_LEN]
        return f"command timed out after {exc.timeout}s: {cmd_desc}"
    return _sanitize_text(str(exc))


def _is_ipv4_port(value: str) -> bool:
    if value.count(":") != 1:
        return False
    host, port = value.split(":", 1)
    if not (port.isascii() and port.isdigit() and 1 <= len(port) <= 5):
        return False
    if not (1 <= int(port) <= 65535):
        return False
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True


def _run(
    cmd: list[str],
    timeout: float = 120,
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    if not isinstance(cmd, list) or not cmd:
        raise ValueError("command must be a non-empty list of strings")
    for arg in cmd:
        if not isinstance(arg, str) or "\x00" in arg:
            raise ValueError("command arguments must be strings without NUL bytes")
    checked_timeout = _validate_timeout(timeout)
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=checked_timeout,
        env=env,
    )
    return subprocess.CompletedProcess(
        args=proc.args,
        returncode=proc.returncode,
        stdout=_sanitize_text(proc.stdout),
        stderr=_sanitize_text(proc.stderr),
    )


def _open_verified_darwin_symlink(dir_fd: int, comp: str) -> int:
    lst = os.lstat(comp, dir_fd=dir_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise ValueError(f"refusing symlinked ancestor: /{comp}")
    target = os.readlink(comp, dir_fd=dir_fd)
    if target not in (f"private/{comp}", f"/private/{comp}"):
        raise ValueError(f"refusing unexpected system symlink target for /{comp}")
    priv_fd = os.open("private", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        if os.fstat(priv_fd).st_uid != 0:
            raise ValueError("refusing non-root /private directory")
        return os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)


def _check_regular_file(path: Path) -> bool:
    """Return True if *path* is a regular file with no symlinked ancestors.

    Returns False only when the file or an ancestor directory does not exist.
    Raises ValueError if any path component is invalid, a symlink (except
    root-owned macOS /var, /tmp, /etc -> private/*), or not a regular file.
    """
    raw = str(path)
    if not raw or "\x00" in raw:
        raise ValueError("invalid APK path")
    raw_path = path if path.is_absolute() else Path(os.getcwd()) / path
    if ".." in raw_path.parts:
        raise ValueError("refusing APK path with parent traversal")
    parts = [part for part in raw_path.parts[1:] if part and part != "."]
    if not parts:
        raise ValueError("invalid APK path")

    dir_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for depth, comp in enumerate(parts[:-1]):
            try:
                next_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
            except FileNotFoundError:
                return False
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    if sys.platform == "darwin" and depth == 0 and comp in _DARWIN_SYSTEM_SYMLINKS:
                        try:
                            next_fd = _open_verified_darwin_symlink(dir_fd, comp)
                        except OSError as inner_exc:
                            raise ValueError(f"refusing unsafe APK ancestor: {_sanitize_text(comp)}") from inner_exc
                    else:
                        raise ValueError(
                            f"refusing symlinked or non-directory APK ancestor: {_sanitize_text(comp)}"
                        ) from exc
                else:
                    raise
            os.close(dir_fd)
            dir_fd = next_fd

        leaf = parts[-1]
        try:
            file_fd = os.open(
                leaf,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=dir_fd,
            )
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("refusing symlinked APK file") from exc
            if exc.errno == errno.EISDIR:
                raise ValueError("APK path is a directory, not a regular file") from exc
            raise
        try:
            st = os.fstat(file_fd)
        finally:
            os.close(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("APK path is not a regular file")
        return True
    finally:
        os.close(dir_fd)


def ensure_apk() -> Path:
    if _check_regular_file(APK):
        return APK
    print("APK missing — building (just agent-assemble)...")
    env = os.environ.copy()
    # Prefer JDK 21 for AGP
    for cand in (
        "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
        "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home",
    ):
        if Path(cand, "bin", "java").is_file():
            env["JAVA_HOME"] = cand
            env["PATH"] = f"{cand}/bin:" + env.get("PATH", "")
            break
    r = _run(["just", "agent-assemble"], timeout=_BUILD_TIMEOUT_SECONDS, env=env)
    if r.returncode != 0 or not _check_regular_file(APK):
        sys.stderr.write(_sanitize_text((r.stdout or "") + (r.stderr or "")) + "\n")
        raise SystemExit("assemble failed")
    return APK


def resolve_serial(alias_or_serial: str) -> str | None:
    alias_or_serial = _validate_ident(alias_or_serial, "alias_or_serial")
    # Already looks like host:port or bare serial
    if ":" in alias_or_serial or alias_or_serial.startswith("RFC") or len(alias_or_serial) > 12:
        if _is_ipv4_port(alias_or_serial):
            # ts/lan ip:5555 — try connect
            _run(["adb", "connect", alias_or_serial], timeout=15)
            return alias_or_serial
    try:
        serial = dev.resolve_adb(alias_or_serial)
    except Exception as e:
        print(f"  resolve_adb failed: {_sanitize_text(str(e))}")
        return None
    if not serial:
        return None
    try:
        serial = _validate_ident(serial, "serial")
    except ValueError as e:
        print(f"  resolve_adb returned invalid serial: {_sanitize_text(str(e))}")
        return None
    # Prefer wireless connect when serial is host:port
    if ":" in serial:
        _run(["adb", "connect", serial], timeout=15)
    return serial


def device_online(serial: str) -> bool:
    serial = _validate_ident(serial, "serial")
    r = _run(["adb", "-s", serial, "get-state"], timeout=10)
    return r.returncode == 0 and (r.stdout or "").strip() == "device"


def _pids(stdout: str | None) -> list[str]:
    """Return bounded, deduplicated positive ASCII numeric PIDs from ``pidof`` output."""
    if not stdout:
        return []
    seen: set[str] = set()
    result: list[str] = []
    for idx, match in enumerate(_NON_WS_RE.finditer(stdout)):
        if idx >= _MAX_PID_TOKENS:
            break
        if match.end() - match.start() > _MAX_PID_DIGITS:
            continue
        token = match.group(0)
        if not (token.isascii() and token.isdigit()):
            continue
        pid_int = int(token)
        if pid_int <= 0:
            continue
        pid = str(pid_int)
        if pid in seen:
            continue
        seen.add(pid)
        result.append(pid)
        if len(result) >= _MAX_PIDS:
            break
    return result


def enforce_single_variant(serial: str, keep_pkg: str) -> None:
    """Guarantee one agent per device: force-stop and uninstall every agent build
    other than ``keep_pkg`` before installing.

    Without this, installing the debug build leaves any previously-installed
    release build (different applicationId) running its own HostService FGS —
    two non-dismissable "UserService bound" notifications and two agents racing
    to bind Shizuku. `adb install -r` only ever replaces the *same* package.
    """
    serial = _validate_ident(serial, "serial")
    keep_pkg = _validate_package(keep_pkg, "keep_pkg")
    for pkg in PKG_VARIANTS:
        if pkg == keep_pkg:
            continue
        pkg = _validate_package(pkg, "package")
        quoted_pkg = shlex.quote(pkg)
        installed = _run(["adb", "-s", serial, "shell", f"pm path {quoted_pkg}"], timeout=10)
        if "package:" not in (installed.stdout or ""):
            continue
        print(f"  removing conflicting agent build {pkg} (force-stop + uninstall)...")
        _run(["adb", "-s", serial, "shell", f"am force-stop {quoted_pkg}"], timeout=10)
        u = _run(["adb", "-s", serial, "shell", f"pm uninstall {quoted_pkg}"], timeout=30)
        if "Success" not in (u.stdout or ""):
            detail = _sanitize_text(u.stderr or u.stdout or "").strip()[:200]
            print(f"  WARN: could not uninstall {pkg}: {detail}")


def stop_stale_user_services(serial: str) -> list[str]:
    """Stop package UserServices that can survive APK/Shizuku replacement."""
    serial = _validate_ident(serial, "serial")
    service_proc = shlex.quote(f"{PKG}:userservice")
    current = _run(
        ["adb", "-s", serial, "shell", f"pidof {service_proc}"],
        timeout=10,
    )
    pids = _pids(current.stdout)
    if pids:
        _run(["adb", "-s", serial, "shell", "kill", *pids], timeout=10)
        time.sleep(1)
    return pids


def agent_processes(serial: str) -> tuple[list[str], list[str]]:
    """Return host and UserService process IDs for rollout verification."""
    serial = _validate_ident(serial, "serial")
    quoted_pkg = shlex.quote(PKG)
    service_proc = shlex.quote(f"{PKG}:userservice")
    host = _run(["adb", "-s", serial, "shell", f"pidof {quoted_pkg}"], timeout=10)
    user_service = _run(
        ["adb", "-s", serial, "shell", f"pidof {service_proc}"],
        timeout=10,
    )
    return _pids(host.stdout), _pids(user_service.stdout)


def _rollout_one(label: str, serial: str) -> bool:
    label = _validate_ident(label, "label")
    serial = _validate_ident(serial, "serial")
    quoted_pkg = shlex.quote(PKG)
    print(f"\n=== {label} ({serial}) ===")
    if not device_online(serial):
        print("  SKIP: adb not online")
        return False
    apk = ensure_apk()
    # One agent per device: drop any other build, and stop the current build's
    # old processes, before laying down the new APK.
    enforce_single_variant(serial, PKG)
    _run(["adb", "-s", serial, "shell", f"am force-stop {quoted_pkg}"], timeout=10)
    print(f"  install {apk.name}...")
    r = _run(["adb", "-s", serial, "install", "-r", str(apk)], timeout=180)
    if r.returncode != 0:
        print("  FAIL install:", _sanitize_text(r.stderr or r.stdout or "")[:300])
        return False
    print("  grant Shizuku...")
    r = _run([sys.executable, str(GRANT), serial], timeout=90)
    grant_out = _sanitize_text(r.stdout or r.stderr or "").strip()
    grant_lines = grant_out.splitlines()
    print("   ", grant_lines[-1] if grant_lines else f"rc={r.returncode}")
    if r.returncode != 0:
        print("  WARN grant failed — continue start attempt")
    time.sleep(4)
    srv = _run(
        ["adb", "-s", serial, "shell", "pgrep -f '[s]hizuku_(plus_)?server'"],
        timeout=10,
    )
    if not (srv.stdout or "").strip():
        print("  WARN: shizuku_server not running after grant (UserService will not bind)")
    stale = stop_stale_user_services(serial)
    if stale:
        print(f"  stopped stale UserService pid(s): {' '.join(stale)}")
    print("  start agent...")
    r = _run([sys.executable, str(START), serial], timeout=90)
    out = _sanitize_text((r.stdout or "") + (r.stderr or "")).strip()
    for line in out.splitlines()[-6:]:
        print("   ", line)
    if r.returncode != 0:
        print("  FAIL start")
        return False
    host_pids, user_service_pids = agent_processes(serial)
    if len(host_pids) != 1 or len(user_service_pids) != 1:
        print(f"  FAIL process verification: host={host_pids or ['none']} userservice={user_service_pids or ['none']}")
        return False
    # verify package version + recent STATUS
    ver = _run(
        ["adb", "-s", serial, "shell", f"dumpsys package {quoted_pkg}"],
        timeout=30,
    )
    for line in _sanitize_text(ver.stdout or "").splitlines():
        if "versionName=" in line:
            print(" ", line.strip())
            break
    time.sleep(4)
    log = _run(
        ["adb", "-s", serial, "shell", "tail -3 /sdcard/stayturgid/logs/agent.log 2>/dev/null"],
        timeout=15,
    )
    sanitized_log = _sanitize_text(log.stdout or "")
    if sanitized_log.strip():
        print("  agent.log:")
        for line in sanitized_log.strip().splitlines()[-3:]:
            print("   ", line)
    else:
        print("  FAIL: no agent.log after rollout")
        return False
    last_status = next(
        (line for line in reversed(sanitized_log.splitlines()) if "[agent] STATUS" in line),
        "",
    )
    if "tailscale_policy=" not in last_status:
        print("  FAIL: no current-format agent STATUS after rollout")
        return False
    print("  OK")
    return True


def rollout_one(label: str, serial: str) -> bool:
    """Roll out one device while always closing its announced control session."""
    label = _validate_ident(label, "label")
    serial = _validate_ident(serial, "serial")
    print(f"🚨📱🚨 USING — {label} — deploy and verify native agent — ~2 min")
    try:
        return _rollout_one(label, serial)
    finally:
        print(f"🟢📱🟢 FREE — {label} — native-agent rollout interaction complete")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("hosts", nargs="*", help="inventory SSH aliases; explicit hosts override offline status")
    p.add_argument("--serial", action="append", default=[], help="raw adb serial(s)")
    p.add_argument("--dry-run", action="store_true", help="print selected targets without ADB interaction")
    args = p.parse_args(argv)

    try:
        raw_targets: list[tuple[str, str]] = []
        for s in args.serial:
            raw_targets.append((s, s))
        for h in args.hosts:
            raw_targets.append((h, h))
        if not args.serial and not args.hosts:
            raw_targets = [(host, host) for host in resolve_hosts([], repo_root=REPO, command_name="rollout.py")]

        if not raw_targets:
            print("No reachable targets.")
            return 1

        targets = [
            (_validate_ident(label, "label"), _validate_ident(target, "target")) for label, target in raw_targets
        ]

        if args.dry_run:
            print("rollout.py targets: " + ", ".join(label for label, _serial in targets))
            return 0

        resolved_targets: list[tuple[str, str]] = []
        for label, target in targets:
            serial = resolve_serial(target)
            if serial:
                resolved_targets.append((label, serial))
            else:
                print(f"=== {label} ===\n  SKIP: unreachable / no adb")
        targets = resolved_targets

        if not targets:
            print("No reachable targets.")
            return 1

        ensure_apk()
        ok = 0
        fail = 0
        skip = 0
        for label, serial in targets:
            try:
                if rollout_one(label, serial):
                    ok += 1
                else:
                    # distinguish skip vs fail crudely
                    if not device_online(serial):
                        skip += 1
                    else:
                        fail += 1
            except KeyboardInterrupt:
                print("interrupted", file=sys.stderr)
                return 130
            except Exception as e:
                print(f"  ERROR: {_format_error(e)}")
                fail += 1

        print(f"\nRollout summary: ok={ok} fail={fail} skip={skip} total={len(targets)}")
        return 0 if fail == 0 else 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        print(f"ERROR: {_format_error(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
