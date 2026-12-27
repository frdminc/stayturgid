#!/usr/bin/env python3
"""Mac-side peer ADB helper (Handsets / Shizuku on Fire via Mac adb).

Same verbs as Termux ``stayturgid_peer_help.py``, using Mac
``~/.config/stayturgid/adbkey`` and ``~/.handsets/hs.jar``.

Usage:
  python3 control/bin/fire_peer_help.py handsets-start --target IP:5555 --serial USB_SERIAL [--port N]
  python3 control/bin/fire_peer_help.py shizuku-start --target IP:5555 --serial USB_SERIAL
  python3 control/bin/fire_peer_help.py ping --target IP:5555 --serial USB_SERIAL

``--serial`` is the requester's USB serial; after ``adb connect`` the target's ``ro.serialno``
must equal it or the helper disconnects and refuses (#328, fail closed).

When invoked via SSH ForceCommand, trusted ``--requester NAME`` arrives on ``sys.argv`` while
untrusted client arguments arrive in ``SSH_ORIGINAL_COMMAND``; the helper checks ``--serial``
and ``--target`` against ``~/.config/stayturgid/peerhelp-requesters.json``
(override: ``STAYTURGID_PEERHELP_REQUESTERS`` outside SSH ForceCommand mode) (#332).
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ROOT = Path.home() / ".config" / "stayturgid"
DEFAULT_REQUESTERS_PATH = ROOT / "peerhelp-requesters.json"
FLEET_ADBKEY = Path(os.environ.get("STAYTURGID_FLEET_ADBKEY", ROOT / "adbkey"))
DEFAULT_JAR = Path(os.environ.get("STAYTURGID_HS_JAR", Path.home() / ".handsets" / "hs.jar"))
REMOTE_JAR = "/data/local/tmp/hs.jar"
SHIZUKU_PKG = "moe.shizuku.privileged.api"
ADB = os.environ.get("STAYTURGID_ADB", "/opt/homebrew/bin/adb")

# On-device native-starter resolution, POSIX sh (toybox/mksh) only — no
# bash-isms: prefer the device's primary ABI's lib dir, else the first
# executable <apkdir>/lib/*/libshizuku.so. No shared-storage start.sh fallback;
# a missing starter fails the command. Kept faithful to stayturgid_device.py.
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


def _adb_env() -> dict[str, str]:
    env = os.environ.copy()
    if FLEET_ADBKEY.is_file():
        keys = str(FLEET_ADBKEY)
        device_key = Path.home() / ".android" / "adbkey"
        if device_key.is_file():
            keys = keys + ":" + str(device_key)
        existing = env.get("ADB_VENDOR_KEYS", "")
        if existing:
            keys = keys + ":" + existing
        env["ADB_VENDOR_KEYS"] = keys
    return env


def _adb(*args: str, timeout: float = 45) -> subprocess.CompletedProcess:
    return subprocess.run(
        [ADB, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=_adb_env(),
    )


def _ensure_connected(target: str, timeout: float = 20) -> None:
    _adb("connect", target, timeout=timeout)
    d = _adb("devices", timeout=15)
    state = None
    for line in (d.stdout or "").splitlines():
        if line.startswith(target) or (line.split() and line.split()[0] == target):
            parts = line.split()
            if len(parts) >= 2:
                state = parts[1]
            break
    if state == "device":
        return
    if state == "unauthorized":
        raise SystemExit("adb %s unauthorized — accept Always allow on target (fleet adbkey)" % target)
    raise SystemExit("adb connect %s failed (state=%s)" % (target, state))


# A USB serial is alphanumeric plus a few separators; anything else is refused before adb runs.
_SERIAL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
# A peer-help target is a routable IPv4 LAN/Tailscale address on the fleet's adb port: never
# loopback (the helper's own adbd), a hostname, or a USB serial the local adb server also lists.
_TARGET_RE = re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}:5555")
_REQUESTER_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_MAX_REGISTRY_BYTES = 1024 * 1024
_FORBIDDEN_SSH_FLAGS = (
    "--requester",
    "--peers-json",
    "--requesters-json",
)


def valid_serial(serial: str | None) -> bool:
    return serial is not None and _SERIAL_RE.fullmatch(serial) is not None


def _valid_requester_name(requester: str | None) -> bool:
    return isinstance(requester, str) and _REQUESTER_RE.fullmatch(requester) is not None


def _parse_ipv4(raw: object) -> ipaddress.IPv4Address | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
        return None
    return addr


def valid_target(target: str | None) -> bool:
    if target is None or _TARGET_RE.fullmatch(target) is None:
        return False
    return _parse_ipv4(target.split(":", 1)[0]) is not None


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key: %r" % key)
        out[key] = value
    return out


def _load_registry(path: str | Path) -> dict[str, object]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise PermissionError("cannot open requester registry (%s)" % exc.strerror) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("requester registry is not a regular file")
        if st.st_size > _MAX_REGISTRY_BYTES:
            raise PermissionError("requester registry exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_REGISTRY_BYTES:
                raise PermissionError("requester registry exceeds size limit")
            chunks.append(chunk)
    except OSError as exc:
        raise PermissionError("cannot read requester registry (%s)" % exc.strerror) from exc
    finally:
        os.close(fd)
    try:
        data = json.loads(b"".join(chunks).decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError) as exc:
        raise PermissionError("invalid requester registry JSON") from exc
    if not isinstance(data, dict):
        raise PermissionError("requester registry root must be an object")
    return data


def _check_requester_entry(
    requester: str,
    entry: dict[str, object],
    target: str,
    serial: str,
) -> tuple[bool, str]:
    expected_serial = entry.get("usb_serial")
    if not isinstance(expected_serial, str) or not valid_serial(expected_serial):
        return False, "requester %r has no valid registered usb_serial" % requester
    if not hmac.compare_digest(serial, expected_serial):
        return False, "serial does not match registered requester %r" % requester
    target_ip = _parse_ipv4(target.split(":", 1)[0])
    if target_ip is None:
        return False, "invalid target IP"
    allowed_ips: set[str] = set()
    for key in ("tailscale", "lan"):
        addr = _parse_ipv4(entry.get(key))
        if addr is not None:
            allowed_ips.add(str(addr))
    if not allowed_ips:
        return False, "requester %r has no valid registered IP addresses" % requester
    if str(target_ip) not in allowed_ips:
        return False, "target %s not registered for requester %r" % (target, requester)
    return True, ""


def _authorize_requester(requester: str | None, target: str | None, serial: str | None) -> tuple[bool, str]:
    if not isinstance(requester, str) or not _valid_requester_name(requester):
        return False, "invalid requester name"
    if not isinstance(serial, str) or not valid_serial(serial):
        return False, "invalid serial"
    if not isinstance(target, str) or not valid_target(target):
        return False, "invalid target"
    if "SSH_ORIGINAL_COMMAND" in os.environ:
        reg_path = Path(DEFAULT_REQUESTERS_PATH)
    else:
        reg_path = Path(os.environ.get("STAYTURGID_PEERHELP_REQUESTERS", str(DEFAULT_REQUESTERS_PATH)))
    try:
        data = _load_registry(reg_path)
    except PermissionError as exc:
        return False, str(exc)
    entry = data.get(requester)
    if not isinstance(entry, dict):
        return False, "requester %r not registered" % requester
    return _check_requester_entry(requester, entry, target, serial)


def _already_listed(target: str) -> bool:
    """True when the adb server already holds a transport named ``target`` (before our connect)."""
    r = _adb("devices", timeout=15)
    return any(line.split() and line.split()[0] == target for line in (r.stdout or "").splitlines())


def verify_identity(target: str, serial: str | None, *, disconnect: bool = True) -> None:
    """Exit unless the device at adb ``target`` reports ``ro.serialno == serial`` (fail closed).

    An unknown serial, an unreadable serial and a mismatch all refuse (#328): a drifted DHCP
    address may now answer for another phone. ``disconnect`` drops the transport this request
    created; it is False when the adb server already held it, because that transport belongs to
    the helper's other tooling. Mirrors the Mac-side ``endpoint_identity_ok``.
    """

    def refuse(message: str) -> None:
        if disconnect:
            _adb("disconnect", target, timeout=10)
        raise SystemExit(message)

    if not valid_serial(serial):
        refuse("refusing %s: no valid requester USB serial to identity-check it against" % target)
    r = _adb("-s", target, "shell", "getprop", "ro.serialno", timeout=15)
    found = (r.stdout or "").replace("\r", "").strip() if r.returncode == 0 else ""
    if found == serial:
        return
    if found:
        refuse("refusing %s: its ro.serialno is %r, expected %r" % (target, found, serial))
    refuse("refusing %s: could not read ro.serialno to confirm it is %r" % (target, serial))


def _identity_checked(target: str, serial: str | None) -> None:
    """Prove ``target`` is the requester before any verb touches it.

    Validates the serial and the target form first, so a bad request does no adb work at all;
    then connects and reads ``ro.serialno``. Only a transport this call created is disconnected.
    """
    if not valid_serial(serial):
        raise SystemExit("refusing %s: no valid requester USB serial to identity-check it against" % target)
    if not valid_target(target):
        raise SystemExit("refusing target %r: peer help only drives IPv4-address:5555 targets" % target)
    preexisting = _already_listed(target)
    _ensure_connected(target)
    verify_identity(target, serial, disconnect=not preexisting)


def _shell(target: str, cmd: str, timeout: float = 30) -> subprocess.CompletedProcess:
    return _adb("-s", target, "shell", cmd, timeout=timeout)


def cmd_ping(target: str) -> int:
    _ensure_connected(target)
    r = _shell(target, "id -u", timeout=15)
    uid = (r.stdout or "").strip().replace("\r", "")
    if r.returncode != 0 or uid != "2000":
        print("FAIL uid=%r" % uid, file=sys.stderr)
        return 1
    print("OK shell uid=2000 target=%s" % target)
    return 0


def cmd_status(target: str) -> int:
    _ensure_connected(target)
    r = _shell(
        target,
        "id -u; pgrep -af '[s]hizuku_(plus_)?server' | head -2; "
        "pgrep -af 'dev.handsets.daemon.Main' | head -3; "
        "test -f %s && echo jar=ok || echo jar=missing" % REMOTE_JAR,
        timeout=20,
    )
    print((r.stdout or "").replace("\r", "").strip())
    return 0 if r.returncode == 0 else 1


def _push_jar(target: str) -> None:
    if not DEFAULT_JAR.is_file():
        check = _shell(target, "test -f %s && echo ok" % REMOTE_JAR, timeout=10)
        if "ok" in (check.stdout or ""):
            return
        raise SystemExit("hs.jar missing (%s)" % DEFAULT_JAR)
    r = _adb("-s", target, "push", str(DEFAULT_JAR), REMOTE_JAR, timeout=60)
    if r.returncode != 0:
        raise SystemExit("adb push hs.jar failed: %s" % ((r.stderr or "").strip()))


def cmd_handsets_start(target: str, port: int) -> int:
    _ensure_connected(target)
    _push_jar(target)
    nice = "hsd%d" % port
    _shell(
        target,
        "pkill -f '%s' 2>/dev/null; pkill -f 'dev.handsets.daemon.Main --port=%d' 2>/dev/null; true" % (nice, port),
        timeout=15,
    )
    time.sleep(0.3)
    start = (
        "CLASSPATH=%s nohup app_process /system/bin --nice-name=%s "
        "dev.handsets.daemon.Main --port=%d >/data/local/tmp/%s.log 2>&1 &" % (REMOTE_JAR, nice, port, nice)
    )
    _shell(target, start, timeout=15)
    deadline = time.time() + 12
    while time.time() < deadline:
        r = _shell(
            target,
            "toybox nc -z 127.0.0.1 %d >/dev/null 2>&1 && echo up || "
            "(ss -lntp 2>/dev/null | grep -q ':%d' && echo up || "
            "grep -q 'listening' /data/local/tmp/%s.log 2>/dev/null && echo up || echo down)" % (port, port, nice),
            timeout=10,
        )
        if "up" in (r.stdout or ""):
            print("OK handsets port=%d target=%s" % (port, target))
            return 0
        time.sleep(0.4)
    log = _shell(target, "tail -20 /data/local/tmp/%s.log" % nice, timeout=10)
    print("FAIL handsets: %s" % ((log.stdout or "").strip()), file=sys.stderr)
    return 1


def cmd_shizuku_start(target: str) -> int:
    _ensure_connected(target)
    r = _shell(target, "pm path %s" % SHIZUKU_PKG, timeout=15)
    apk = ""
    for line in (r.stdout or "").splitlines():
        line = line.strip().replace("\r", "")
        if line.startswith("package:"):
            apk = line.split(":", 1)[1]
            break
    if not apk:
        print("FAIL Shizuku not installed", file=sys.stderr)
        return 1
    start = _SHIZUKU_NATIVE_START.replace("@APKDIR@", apk.rsplit("/", 1)[0])
    out = _shell(target, start, timeout=30)
    text = ((out.stdout or "") + (out.stderr or "")).replace("\r", "")
    time.sleep(1.5)
    check = _shell(target, "pgrep -f '[s]hizuku_(plus_)?server' >/dev/null && echo up", timeout=10)
    if "up" in (check.stdout or ""):
        print("OK shizuku_server target=%s" % target)
        return 0
    print("FAIL shizuku start: %s" % text.strip()[:500], file=sys.stderr)
    return 1


def run_verb(verb: str, target: str, port: int, serial: str | None, requester: str | None = None) -> int:
    if verb not in ("handsets-start", "shizuku-start", "ping", "status"):
        print("unknown verb %r" % verb, file=sys.stderr)
        return 2
    if requester is not None:
        ok, reason = _authorize_requester(requester, target, serial)
        if not ok:
            print("denied: %s" % reason, file=sys.stderr)
            return 1
    _identity_checked(target, serial)
    if verb == "ping":
        return cmd_ping(target)
    if verb == "status":
        return cmd_status(target)
    if verb == "handsets-start":
        return cmd_handsets_start(target, port)
    if verb == "shizuku-start":
        return cmd_shizuku_start(target)
    print("unknown verb %r" % verb, file=sys.stderr)
    return 2


def _parse_trusted_requester_argv(argv: list[str]) -> tuple[str | None, str | None]:
    """Parse trusted ForceCommand argv strictly: only a single ``--requester <name>`` is allowed."""
    requester: str | None = None
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--requester":
            if requester is not None:
                return None, "denied: duplicate --requester"
            if i + 1 >= len(argv):
                return None, "denied: missing value for --requester"
            requester = argv[i + 1]
            i += 2
            continue
        if tok.startswith("--requester="):
            if requester is not None:
                return None, "denied: duplicate --requester"
            requester = tok.split("=", 1)[1]
            i += 1
            continue
        return None, "denied: unexpected trusted argument %r" % tok
    if requester is None:
        return None, "denied: missing server-side --requester"
    if not _valid_requester_name(requester):
        return None, "denied: invalid server-side --requester %r" % requester
    return requester, None


def _reject_forbidden_ssh_tokens(parts: list[str]) -> str | None:
    for tok in parts:
        if tok == "--":
            return "denied: '--' separator not allowed in SSH_ORIGINAL_COMMAND"
        for flag in _FORBIDDEN_SSH_FLAGS:
            if tok == flag or tok.startswith(flag + "="):
                return "denied: %s not allowed in SSH_ORIGINAL_COMMAND" % flag
    return None


def _from_ssh_original(trusted_argv: list[str]) -> int:
    requester, err = _parse_trusted_requester_argv(trusted_argv)
    if err is not None:
        print(err, file=sys.stderr)
        return 1
    raw = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    if not raw.strip():
        print("denied: empty SSH_ORIGINAL_COMMAND", file=sys.stderr)
        return 1
    # Expected: VERB --target T --serial S [--port N]
    try:
        parts = shlex.split(raw)
    except ValueError:
        print("denied: bad SSH_ORIGINAL_COMMAND", file=sys.stderr)
        return 1
    if not parts:
        print("denied: empty SSH_ORIGINAL_COMMAND", file=sys.stderr)
        return 1
    forbidden_err = _reject_forbidden_ssh_tokens(parts)
    if forbidden_err is not None:
        print(forbidden_err, file=sys.stderr)
        return 1
    verbs = ("handsets-start", "shizuku-start", "ping", "status")
    verb: str | None = None
    target: str | None = None
    serial: str | None = None
    port: int | None = None
    i = 0
    while i < len(parts):
        tok = parts[i]
        if tok in verbs:
            if verb is not None:
                print("denied: duplicate verb in SSH_ORIGINAL_COMMAND", file=sys.stderr)
                return 1
            verb = tok
        elif tok == "--target":
            if target is not None or i + 1 >= len(parts):
                print("denied: invalid --target", file=sys.stderr)
                return 1
            target = parts[i + 1]
            i += 1
        elif tok == "--serial":
            if serial is not None or i + 1 >= len(parts):
                print("denied: invalid --serial", file=sys.stderr)
                return 1
            serial = parts[i + 1]
            i += 1
        elif tok == "--port":
            if port is not None or i + 1 >= len(parts):
                print("denied: invalid --port", file=sys.stderr)
                return 1
            try:
                port = int(parts[i + 1])
            except ValueError:
                print("denied: invalid --port", file=sys.stderr)
                return 1
            if not (1 <= port <= 65535):
                print("denied: invalid --port", file=sys.stderr)
                return 1
            i += 1
        elif tok.startswith("-"):
            print("denied: unexpected flag %r in SSH_ORIGINAL_COMMAND" % tok, file=sys.stderr)
            return 1
        else:
            print("denied: unexpected token %r in SSH_ORIGINAL_COMMAND" % tok, file=sys.stderr)
            return 1
        i += 1
    if not verb or not target or not valid_serial(serial):
        print("denied: need verb + --target + --serial", file=sys.stderr)
        return 1
    ok, reason = _authorize_requester(requester, target, serial)
    if not ok:
        print("denied: %s" % reason, file=sys.stderr)
        return 1
    return run_verb(verb, target, port if port is not None else 9012, serial)


def main(argv: list[str] | None = None) -> int:
    cli_argv = sys.argv[1:] if argv is None else list(argv)
    if "SSH_ORIGINAL_COMMAND" in os.environ:
        return _from_ssh_original(cli_argv)
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("verb", choices=("handsets-start", "shizuku-start", "ping", "status"))
    p.add_argument("--target", required=True)
    p.add_argument("--serial", required=True, help="USB serial the target must report as ro.serialno")
    p.add_argument("--port", type=int, default=9012)
    p.add_argument(
        "--requester",
        default=None,
        help="Requester peer name to authorize against peerhelp-requesters.json (required over SSH)",
    )
    args = p.parse_args(cli_argv)
    if not (1 <= args.port <= 65535):
        print("denied: invalid port %r" % args.port, file=sys.stderr)
        return 1
    if args.requester is not None:
        ok, reason = _authorize_requester(args.requester, args.target, args.serial)
        if not ok:
            print("denied: %s" % reason, file=sys.stderr)
            return 1
    return run_verb(args.verb, args.target, args.port, args.serial)


if __name__ == "__main__":
    raise SystemExit(main())
