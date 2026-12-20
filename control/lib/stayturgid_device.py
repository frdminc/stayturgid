#!/usr/bin/env python3
from __future__ import annotations

"""Shared Mac-side device helpers (Python).

Pure, unit-tested logic (JSON patching, uid/UI-XML parsing, device resolution)
plus a small privileged-shell runner. Imported across control/bin and
control/tools scripts — replaces the fragile python-in-bash heredocs and
`tr '>' '\n' | grep | sed` UI parsing that were easy to get wrong under
macOS bash/zsh.
"""
import contextlib
import json
import math
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata

_UNSAFE_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_MAX_CONF_BYTES = 1024 * 1024
_MAX_JSON_BYTES = 1024 * 1024
_MAX_JSON_DEPTH = 64
_MAX_UID = 2**31 - 1
_MAX_PKG_LEN = 255
_MAX_RUN_TIMEOUT = 86400.0
_ANDROID_PKG_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*\Z")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _has_unsafe_chars(text: str) -> bool:
    return any(ch == "\x00" or unicodedata.category(ch) in _UNSAFE_UNICODE_CATS for ch in text)


def _has_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _safe_home() -> str | None:
    """Return a validated absolute HOME directory from the environment, without pwd fallback."""
    home = os.environ.get("HOME")
    if (
        not isinstance(home, str)
        or not home
        or home != home.strip()
        or not os.path.isabs(home)
        or _has_unsafe_chars(home)
    ):
        return None
    return home


def _default_devices_conf() -> str:
    raw = os.environ.get("STAYTURGID_DEVICES_CONF")
    if raw is not None:
        if not isinstance(raw, str) or not raw or raw != raw.strip() or _has_unsafe_chars(raw):
            return ""
        return raw
    home = _safe_home()
    if home is None:
        return ""
    return os.path.join(home, ".config", "stayturgid", "devices.conf")


def _read_regular_text(path: str | os.PathLike[str], max_bytes: int = _MAX_CONF_BYTES) -> str | None:
    """Read a UTF-8 regular file without following symlinks or blocking, capped at max_bytes."""
    if type(max_bytes) is not int or max_bytes < 0:
        return None
    try:
        raw_path = os.fspath(path)
    except TypeError:
        return None
    if not isinstance(raw_path, str) or not raw_path or _has_unsafe_chars(raw_path):
        return None
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd: int | None = None
    try:
        fd = os.open(raw_path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        data = b"".join(chunks)
    except (OSError, ValueError):
        return None
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant: {token!r}")


def _parse_strict_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float: {token!r}")
    return val


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _validate_json_tree(root: object, max_depth: int = _MAX_JSON_DEPTH) -> None:
    stack: list[tuple[object, int]] = [(root, 1 if isinstance(root, (dict, list)) else 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("JSON nesting exceeds maximum depth")
        if isinstance(cur, str):
            if _has_lone_surrogate(cur):
                raise ValueError("JSON contains lone surrogate")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str) or _has_lone_surrogate(k):
                    raise ValueError("JSON key contains lone surrogate")
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
                elif isinstance(v, str) and _has_lone_surrogate(v):
                    raise ValueError("JSON contains lone surrogate")
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
                elif isinstance(item, str) and _has_lone_surrogate(item):
                    raise ValueError("JSON contains lone surrogate")


def _loads_strict_json(text: str, max_bytes: int = _MAX_JSON_BYTES) -> object:
    """Parse JSON with byte cap, depth cap, finite floats, unique keys, and no lone surrogates."""
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError(f"invalid max_bytes: {max_bytes!r}")
    if not isinstance(text, str):
        raise ValueError("JSON input must be str")
    if len(text) > max_bytes:
        raise ValueError("JSON input exceeds maximum size")
    try:
        encoded_len = len(text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("JSON input contains lone surrogate") from exc
    if encoded_len > max_bytes:
        raise ValueError("JSON input exceeds maximum size")
    try:
        data = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_strict_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds maximum depth") from exc
    _validate_json_tree(data, _MAX_JSON_DEPTH)
    return data


def _validate_android_pkg(pkg: object) -> str:
    if (
        type(pkg) is not str
        or not pkg
        or len(pkg) > _MAX_PKG_LEN
        or _has_unsafe_chars(pkg)
        or _ANDROID_PKG_RE.fullmatch(pkg) is None
    ):
        raise ValueError(f"invalid Android package name: {pkg!r}")
    return pkg


def _validate_ssh_host(host: object) -> str:
    if (
        type(host) is not str
        or not host
        or host.startswith("-")
        or any(ch.isspace() for ch in host)
        or _has_unsafe_chars(host)
    ):
        raise ValueError(f"invalid ssh_host: {host!r}")
    return host


def _validate_adb_target(target: object) -> str:
    if (
        type(target) is not str
        or not target
        or target != target.strip()
        or target.startswith("-")
        or _has_unsafe_chars(target)
    ):
        raise ValueError(f"invalid adb target: {target!r}")
    return target


def _validate_shell_cmd(cmd: object) -> str:
    if type(cmd) is not str or not cmd or "\x00" in cmd:
        raise ValueError("invalid shell command")
    return cmd


def _validate_device_path(path: object) -> str:
    if type(path) is not str or not path or path != path.strip() or path.startswith("-") or _has_unsafe_chars(path):
        raise ValueError(f"invalid device path: {path!r}")
    return path


def _validate_local_path(path: object) -> str:
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"invalid local path: {path!r}")
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or _has_unsafe_chars(raw):
        raise ValueError(f"invalid local path: {path!r}")
    return raw


DEVICES_CONF: str = _default_devices_conf()
# IdentityAgent=none + IdentitiesOnly=yes: never reach the 1Password agent (Touch ID prompt
# for unrelated keys, e.g. vps-primary, t2e 2026-10-17); bare-IP/localhost targets match no Host block.
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes"]

# Cached absolute adb path — launchd agents often have no Homebrew on PATH.
_ADB_BIN: str | None = None


def adb_bin() -> str:
    """Return an absolute path to adb when possible (launchd-safe).

    Order: STAYTURGID_ADB env, Homebrew paths, PATH lookup, bare ``adb``.
    """
    global _ADB_BIN
    if _ADB_BIN is not None:
        return _ADB_BIN
    env = os.environ.get("STAYTURGID_ADB", "").strip()
    candidates = [
        env,
        "/opt/homebrew/bin/adb",
        "/usr/local/bin/adb",
        shutil.which("adb") or "",
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            _ADB_BIN = c
            return _ADB_BIN
    _ADB_BIN = env or "adb"
    return _ADB_BIN


# --------------------------------------------------------------------------
# Pure helpers (unit-tested)
# --------------------------------------------------------------------------
def patch_shizuku_json(current_text, uid, pkg):
    """Add/replace a uid->pkg authorization in shizuku.json, preserving all
    other entries. Mirrors the old embedded heredoc exactly."""
    if type(uid) is not int or uid < 0 or uid > _MAX_UID:
        raise ValueError(f"invalid Android uid: {uid!r}")
    pkg = _validate_android_pkg(pkg)
    if current_text is None:
        raw = ""
    elif isinstance(current_text, str):
        raw = current_text if len(current_text) > _MAX_JSON_BYTES else current_text.strip()
    else:
        raise ValueError("current_text must be str or None")
    try:
        data: object = _loads_strict_json(raw) if raw else {"version": 2, "packages": []}
    except ValueError:
        data = {"version": 2, "packages": []}
    # Handle double-encoded JSON (written by json.dump of a json.dumps result).
    if isinstance(data, str):
        try:
            data = _loads_strict_json(data)
        except ValueError:
            data = {"version": 2, "packages": []}
    if not isinstance(data, dict):
        data = {"version": 2, "packages": []}
    packages = data.get("packages", [])
    if not isinstance(packages, list):
        data = {"version": 2, "packages": []}
        packages = []
    pkgs = [e for e in packages if isinstance(e, dict) and not (type(e.get("uid")) is int and e.get("uid") == uid)]
    pkgs.append({"uid": uid, "flags": 2, "packages": [pkg]})
    data["packages"] = pkgs
    return json.dumps(data, separators=(",", ":"), allow_nan=False)


def parse_uid(pm_output):
    """`pm list packages -U <pkg>` -> uid string, or None. (package:...  uid:10123)"""
    m = re.search(r"uid:(\d+)", pm_output or "")
    return m.group(1) if m else None


def iter_devices_conf(conf_path=None):
    """Yield ``(name, usb_serial, tailscale_ip, lan_ip, label)`` for each devices.conf row.

    Line format: ``name usb_serial tailscale_ip [lan_ip] [device_label]``.
    Missing fields → ``"-"``. Single source of truth for launchd monitors and
    resolve helpers (review L9).
    """
    conf_path = DEVICES_CONF if conf_path is None else conf_path
    text = _read_regular_text(conf_path)
    if text is None:
        return
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        name = parts[0]
        usb, ts_ip = parts[1], parts[2]
        lan = parts[3] if len(parts) > 3 else "-"
        label = parts[4] if len(parts) > 4 else "-"
        yield name, usb, ts_ip, lan, label


def iter_monitor_hosts(conf_path=None):
    """Yield ``(name, tailscale_ip, lan_ip)`` — monitors that ignore USB serial."""
    for name, _usb, ts_ip, lan, *_label in iter_devices_conf(conf_path):
        yield name, ts_ip, lan


_FLAG_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]*=[^ ]+$")
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})


def device_flags(alias, conf_path=None) -> dict[str, str]:
    """Return trailing ``key=value`` policy flags for ``alias`` from devices.conf.

    Flags are optional trailing tokens after column 4 (v4 schema), e.g.
    ``alert_on_offline=true`` or ``usb_heal=false``. v3 rows with no flags
    return an empty dict.
    """
    conf_path = DEVICES_CONF if conf_path is None else conf_path
    flags: dict[str, str] = {}
    text = _read_regular_text(conf_path)
    if text is None:
        return flags
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3 or parts[0] != alias:
            continue
        for tok in parts[4:]:
            if _FLAG_TOKEN_RE.match(tok):
                k, v = tok.split("=", 1)
                flags[k] = v
        return flags
    return flags


def device_flag_bool(alias, key: str, default: bool, conf_path=None) -> bool:
    """Boolean policy flag for ``alias`` from devices.conf, falling back to ``default``."""
    raw = device_flags(alias, conf_path).get(key)
    if raw is None:
        return default
    low = raw.strip().lower()
    if low in _TRUE_VALUES:
        return True
    if low in _FALSE_VALUES:
        return False
    return default


def device_row(alias, conf_path=None):
    """alias -> (usb_serial, tailscale_ip, lan_ip) from devices.conf, or None."""
    conf_path = DEVICES_CONF if conf_path is None else conf_path
    for name, usb, ts_ip, lan, *_label in iter_devices_conf(conf_path):
        if name == alias:
            return (usb, ts_ip, lan)
    return None


def alias_for_host(host, conf_path=None):
    """Reverse-lookup: the devices.conf alias whose tailscale_ip or lan_ip is ``host``.

    Some callers only have a device's network address in hand (e.g. a Fire-OS
    peer-start target's Tailscale IP, which is what the *peer* device uses to
    reach it) and need the alias to find the Mac's own preferred adb transport
    for that same physical device via [resolve_adb] — usually USB, since the
    Mac is frequently not Tailscale-reachable to the target even when a peer
    is. Returns None for hosts not in devices.conf (unknown target).
    """
    for name, _usb, ts_ip, lan, *_label in iter_devices_conf(conf_path):
        if host in (ts_ip, lan):
            return name
    return None


def resolve_adb(alias, conf_path=None):
    """USB when online, else first reachable wireless endpoint (LAN then Tailscale).

    Unknown aliases pass through unchanged (raw serial / host:port).
    Keep in sync with ansible_collections/.../adb_resolve.py.
    """
    row = device_row(alias, conf_path)
    if not row:
        return alias

    def run_command(cmd):
        r = _run(cmd)
        if r is None or type(r.returncode) is not int:
            return 127, "", ""
        return r.returncode, r.stdout or "", r.stderr or ""

    # Reuse collection resolver when running from the repo checkout.
    import importlib.util

    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    mod_path = os.path.join(
        root,
        "ansible_collections",
        "stayturgid",
        "android_common",
        "plugins",
        "module_utils",
        "adb_resolve.py",
    )
    if os.path.isfile(mod_path):
        spec = importlib.util.spec_from_file_location("_adb_resolve", mod_path)
        if spec is not None and spec.loader is not None:
            _ar = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(_ar)
            return _ar.resolve_adb(alias, run_command, conf_path)

    # Minimal fallback when collection path is unavailable.
    usb, ts_ip, _lan = row
    if usb in ("", "-"):
        # No serial, no identity check: no wireless endpoint is guessed.
        sys.stderr.write(
            "stayturgid_device: %s has no USB serial in devices.conf; its wireless endpoints are not used\n" % alias
        )
        return alias
    r = _run([adb_bin(), "devices"])
    if r is not None and type(r.returncode) is int and r.returncode == 0 and ("%s\tdevice" % usb) in (r.stdout or ""):
        return usb
    # A LAN address cannot be confirmed here and may now belong to another phone.
    if ts_ip not in ("", "-"):
        return "%s:5555" % ts_ip
    return alias


def usb_serial_for(alias, conf_path=None):
    """Inventory USB serial of ``alias`` (devices.conf column 2), or "-" when unknown."""
    row = device_row(alias, conf_path)
    return row[0] if row else "-"


def endpoint_identity_ok(endpoint, usb_serial, timeout=10, report=None):
    """True when the device behind adb ``endpoint`` reports ro.serialno == ``usb_serial``.

    DHCP LAN addresses drift: a stale inventory address can now belong to
    another phone (hd8's .157 is m11's), and adb connects to whatever answers.
    Every wireless endpoint a monitor or resolver is about to trust goes
    through this check; a mismatch or an unreadable serial rejects it and is
    reported. With no known USB serial there is nothing to compare, so the
    endpoint is refused as well: no endpoint passed to this check skips it.
    Mirrors ansible_collections/.../adb_resolve.py endpoint_identity_ok().
    """
    if not usb_serial or usb_serial == "-":
        (report or (lambda m: sys.stderr.write("stayturgid_device: %s\n" % m)))(
            "skipping %s: the inventory has no USB serial for this device, so a wireless endpoint cannot be "
            "identity-checked" % endpoint
        )
        return False
    r = _run([adb_bin(), "-s", endpoint, "shell", "getprop", "ro.serialno"], timeout=timeout)
    found = (
        (r.stdout or "").replace("\r", "").strip()
        if r is not None and type(r.returncode) is int and r.returncode == 0
        else ""
    )
    if found == usb_serial:
        return True
    if found:
        msg = "skipping %s: its ro.serialno is %r, the inventory expects %r" % (endpoint, found, usb_serial)
    else:
        msg = "skipping %s: could not read ro.serialno to confirm it is %r" % (endpoint, usb_serial)
    (report or (lambda m: sys.stderr.write("stayturgid_device: %s\n" % m)))(msg)
    return False


def resolve_ssh_host(alias, conf_path=None):
    """SSH alias for a known device, else '' (raw serial isn't SSH-addressable)."""
    return alias if device_row(alias, conf_path) else ""


# Pure XML parsers live in control/lib/ui_parse.py (Mac + Termux).
_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
from ui_parse import (  # noqa: F401
    parse_button_center,
    parse_content_desc_center,
    parse_switch,
    parse_text_center,
)

_ADB_SHELL_MOD = None


def _adb_shell_module():
    """Lazily load the collection's adb_shell.py for its dumpsys parser.

    Same dynamic-load pattern as [resolve_adb] -- reuses the collection's
    already-tested text parsing (multi-user-profile ``--`` sections) instead
    of duplicating it here.
    """
    global _ADB_SHELL_MOD
    if _ADB_SHELL_MOD is not None:
        return _ADB_SHELL_MOD
    import importlib.util

    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    mod_path = os.path.join(
        repo_root,
        "ansible_collections",
        "stayturgid",
        "android_common",
        "plugins",
        "module_utils",
        "adb_shell.py",
    )
    spec = importlib.util.spec_from_file_location("_adb_shell", mod_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module from {mod_path}")
    _mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(_mod)
    _ADB_SHELL_MOD = _mod
    return _ADB_SHELL_MOD


def _parse_permission_granted(dumpsys_output, permission):
    return _adb_shell_module().parse_permission_granted(dumpsys_output, permission)


# --------------------------------------------------------------------------
# I/O
# --------------------------------------------------------------------------
def _validate_argv(args: object) -> list[str]:
    if isinstance(args, (str, bytes, bytearray)):
        raise ValueError("argv must be a sequence of arguments, not str/bytes")
    if not isinstance(args, (list, tuple)) or not args:
        raise ValueError("argv must be a non-empty list or tuple")
    argv: list[str] = []
    for item in args:
        if isinstance(item, str):
            s = item
        elif isinstance(item, os.PathLike):
            raw = os.fspath(item)
            if not isinstance(raw, str):
                raise ValueError("argv PathLike must yield str")
            s = raw
        else:
            raise ValueError(f"invalid argv element: {type(item).__name__}")
        if not argv and not s:
            raise ValueError("argv[0] must be non-empty")
        if "\x00" in s:
            raise ValueError("argv element contains NUL byte")
        argv.append(s)
    return argv


def _validate_timeout(timeout: object) -> float | None:
    if timeout is None:
        return None
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"invalid timeout: {timeout!r}")
    try:
        val = float(timeout)
    except OverflowError as exc:
        raise ValueError(f"timeout overflow: {timeout!r}") from exc
    if not math.isfinite(val) or val <= 0 or val > _MAX_RUN_TIMEOUT:
        raise ValueError(f"timeout out of range: {timeout!r}")
    return val


def _run(args, **kw):
    if kw.get("shell", False) is not False:
        raise ValueError("shell must be False")
    run_kw = dict(kw)
    run_kw.pop("shell", None)
    try:
        argv = _validate_argv(args)
        if "timeout" in run_kw:
            run_kw["timeout"] = _validate_timeout(run_kw["timeout"])
        if run_kw.get("input") is None and "stdin" not in run_kw:
            run_kw["stdin"] = subprocess.DEVNULL
        run_kw["capture_output"] = True
        run_kw["text"] = True
        run_kw["encoding"] = "utf-8"
        run_kw["errors"] = "replace"
        return subprocess.run(argv, shell=False, **run_kw)
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return None


# Fire OS / aliases without Termux→localhost:5555 — Mac adb is authoritative.
MAC_ADB_PRIV_ALIASES = frozenset({"fireos-device"})

# On-device native-starter resolution, POSIX sh (toybox/mksh) only — no
# bash-isms: prefer the device's primary ABI's lib dir, else the first
# executable <apkdir>/lib/*/libshizuku.so. No shared-storage start.sh fallback;
# a missing starter fails the command. Mirrors shizuku_lifecycle.py.
_SHIZUKU_NATIVE_START = (
    "d=@APKDIR@; "
    "abi=$(getprop ro.product.cpu.abi 2>/dev/null); "
    'case "$abi" in arm64-v8a) abi=arm64;; armeabi-v7a) abi=arm;; x86_64) abi=x86_64;; x86) abi=x86;; *) abi= ;; esac; '
    "libdir=; "
    'if [ -n "$abi" ] && [ -x "$d/lib/$abi/libshizuku.so" ]; then libdir=$d/lib/$abi; '
    'else for e in "$d"/lib/*/libshizuku.so; do if [ -x "$e" ]; then libdir=${e%/*}; break; fi; done; fi; '
    'if [ -n "$libdir" ]; then LD_LIBRARY_PATH=$libdir "$libdir/libshizuku.so"; '
    'else echo "shizuku native starter not found" >&2; exit 1; fi'
)


class PrivShell:
    """Run privileged shell commands on a device.

    Prefer Termux SSH → ``adb -s localhost:5555`` when that channel works
    (oneui-device/stock-android-device). Fire OS (fireos-device) and raw serials use Mac ``adb -s <target>`` —
    there is no Termux loopback on those hosts.
    """

    def __init__(self, alias, conf_path=None):
        self.alias = alias
        self.target = resolve_adb(alias, conf_path)
        self.ssh_host = None
        if alias not in MAC_ADB_PRIV_ALIASES:
            self.ssh_host = resolve_ssh_host(alias, conf_path)

    def sh(self, cmd, timeout=30):
        """Privileged ``adb shell <cmd>``. Returns (rc, stdout)."""
        cmd = _validate_shell_cmd(cmd)
        if self.ssh_host:
            ssh_host = _validate_ssh_host(self.ssh_host)
            remote = "adb -s localhost:5555 shell %s\n" % shlex.quote(cmd)
            r = _run(["ssh", *SSH_OPTS, "--", ssh_host, "bash", "-s"], input=remote, timeout=timeout)
        else:
            target = _validate_adb_target(self.target)
            r = _run([adb_bin(), "-s", target, "shell", cmd], timeout=timeout)
        if r is None or type(r.returncode) is not int:
            return 127, ""
        return r.returncode, (r.stdout or "").replace("\r", "")

    def push(self, local_path, remote_path):
        target = _validate_adb_target(self.target)
        local = _validate_local_path(local_path)
        remote = _validate_device_path(remote_path)
        r = _run([adb_bin(), "-s", target, "push", local, remote])
        return r is not None and type(r.returncode) is int and r.returncode == 0

    def app_uid(self, pkg):
        pkg = _validate_android_pkg(pkg)
        return parse_uid(self.sh("pm list packages -U %s" % shlex.quote(pkg))[1])

    def read_shizuku_json(self, path):
        """Return (current_text, ok). Distinguishes missing (ok, '') from a
        failed read (not ok) so the caller never clobbers other apps' grants."""
        path = _validate_device_path(path)
        quoted = shlex.quote(path)
        if self.sh("true")[0] != 0:
            return "", False  # no privileged shell
        if self.sh("test -f %s" % quoted)[0] == 0:
            rc, text = self.sh("cat %s" % quoted)
            if rc != 0 or not text.strip():
                return "", False  # exists but read failed or empty — abort
            return text, True
        return "", True  # missing -> fresh config is fine

    def install_shizuku_json(self, content, staging, path):
        """Push new shizuku.json content and move it into place (chmod 666)."""
        staging = _validate_device_path(staging)
        path = _validate_device_path(path)
        if not isinstance(content, str):
            raise ValueError("content must be str")
        fd, tmp_name = tempfile.mkstemp(prefix="shizuku-", suffix=".json")
        try:
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as tmp:
                    fd = -1
                    tmp.write(content)
            finally:
                if fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(fd)
            if not self.push(tmp_name, staging):
                return False
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
        q_staging = shlex.quote(staging)
        q_path = shlex.quote(path)
        return self.sh("cp %s %s && chmod 666 %s" % (q_staging, q_path, q_path))[0] == 0

    # ----------------------------------------------------------------------
    # Shizuku process lifecycle
    #
    # ShizukuConfigManager only reconciles its in-memory authorization state
    # (and shizuku.json's cached flags) from the real `pm grant`/`pm revoke`
    # state at server *startup*. A `pm grant` alone has no effect on an
    # already-running server -- only a restart (or the very first start)
    # makes a new grant/revoke actually take effect. Mirrors
    # ansible_collections/.../module_utils/shizuku_lifecycle.py.
    # ----------------------------------------------------------------------
    SHIZUKU_PKG = "moe.shizuku.privileged.api"
    HEADLESS_STATUS = "moe.shizuku.privileged.api.HEADLESS_STATUS"

    def shizuku_running(self):
        """True if the Shizuku server process is currently alive on device."""
        action = _validate_android_pkg(self.HEADLESS_STATUS)
        pkg = _validate_android_pkg(self.SHIZUKU_PKG)
        rc, out = self.sh("am broadcast -a %s -p %s 2>/dev/null" % (shlex.quote(action), shlex.quote(pkg)))
        if rc == 0 and "result=1" in out:
            return True
        rc, out = self.sh("pgrep -f '[s]hizuku_(plus_)?server' >/dev/null && echo up")
        return rc == 0 and "up" in out

    def resolve_shizuku_apk(self, pkg=None):
        """Return the installed Shizuku APK path via `pm path`, or None.

        The native lib dir is resolved on the device at start time (the APK
        only ships the ABIs it was built for); callers only need the APK path.
        """
        pkg = self.SHIZUKU_PKG if pkg is None else pkg
        pkg = _validate_android_pkg(pkg)
        rc, out = self.sh("pm path %s" % shlex.quote(pkg))
        if rc != 0:
            return None
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("package:"):
                apk_path = line.split(":", 1)[1].strip()
                try:
                    return _validate_device_path(apk_path)
                except ValueError:
                    return None
        return None

    def restart_shizuku_if_running(self, pkg=None):
        """Force a Shizuku server restart, but only if one is already running.

        Returns (attempted, ok). A permission change made while Shizuku isn't
        running needs no action -- the next natural start already reconciles
        from the real `pm grant` state.
        """
        pkg = self.SHIZUKU_PKG if pkg is None else pkg
        pkg = _validate_android_pkg(pkg)
        if not self.shizuku_running():
            return False, True
        apk = self.resolve_shizuku_apk(pkg)
        if not apk:
            return True, False
        apk = _validate_device_path(apk)
        if "/" not in apk:
            return True, False
        apk_dir = apk.rsplit("/", 1)[0] or "/"
        rc, _out = self.sh(
            _SHIZUKU_NATIVE_START.replace("@APKDIR@", shlex.quote(apk_dir)),
            timeout=30,
        )
        return True, rc == 0

    def is_permission_granted(self, pkg, permission):
        """True if `permission` shows granted=true in `pkg`'s runtime permissions.

        Reuses the collection's own dumpsys-section parser (handles the
        multi-user-profile ``--`` separated sections correctly) rather than
        re-implementing text parsing here.
        """
        pkg = _validate_android_pkg(pkg)
        if type(permission) is not str or not permission or _has_unsafe_chars(permission):
            raise ValueError(f"invalid permission name: {permission!r}")
        rc, out = self.sh("dumpsys package %s" % shlex.quote(pkg))
        if rc != 0:
            return False
        return _parse_permission_granted(out, permission)
