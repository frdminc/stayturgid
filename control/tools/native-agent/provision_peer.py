#!/usr/bin/env python3
"""Provision native-agent peer-start assignment (issue #61).

Writes a ``peer.json`` telling the agent which Fire-OS device(s) it should keep
Shizuku running on over external ADB. The agent reads it from its app-private
files dir (preferred) or its external files dir (fallback); this tool writes the
private copy via ``run-as`` on the debug build, and the external copy otherwise.

The targets are plain ``host:port`` (Tailscale IP + adbd port 5555) — not a
secret. The ADB *key* is generated on-device by the agent (best practice, see
issue #61); nothing sensitive is pushed here.

Usage:
  ./provision_peer.py <peer-host-or-serial> <target-ip:5555> [more targets...]
  ./provision_peer.py --start <peer> <target:5555>     # provision then trigger
  ./provision_peer.py --show  <peer>                   # print current peer.json

Default package is the fleet release build (org.stayturgid.agent). This helper
writes the same external peer.json that normal Ansible deploys reconcile;
durable assignments still belong in site inventory.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "control" / "lib"))
import adb_cli as adb  # noqa: E402

DEFAULT_PKG = "org.stayturgid.agent"
DEBUG_PKG = "org.stayturgid.agent.debug"
PKG_OVERRIDE = os.environ.get("STAYTURGID_AGENT_PKG")
PKG = PKG_OVERRIDE if PKG_OVERRIDE is not None else DEFAULT_PKG
PEER_START_RECEIVER = "org.stayturgid.agent.PeerStartReceiver"
PEER_START_ACTION = "org.stayturgid.agent.action.PEER_START_NOW"
SHIZUKU_PKG = os.environ.get("STAYTURGID_SHIZUKU_PKG", "moe.shizuku.privileged.api")
STAGING = "/data/local/tmp/stayturgid_peer.json"
FILE_NAME = "peer.json"

_MAX_PKG_LEN = 128
_MAX_SERIAL_LEN = 128
_MAX_HOSTNAME_LEN = 253
_MAX_TARGET_LEN = 259
_MAX_OUTPUT_LEN = 4096
_MAX_RAW_OUTPUT_LEN = 65536
_TRUNCATED_MARKER = "...[truncated]"
_DISALLOWED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

_PKG_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z", re.ASCII)
_SERIAL_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_HOSTNAME_RE = re.compile(
    r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z",
    re.ASCII,
)
_IPV4_CANDIDATE_RE = re.compile(r"\A[0-9.]+\Z", re.ASCII)
_PORT_RE = re.compile(r"\A[0-9]{1,5}\Z", re.ASCII)
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]*[0-~]?"
    r"|[\x80-\x9f]"
)
_SCHEME_PATTERN = r"[A-Za-z][A-Za-z0-9+.-]*://"
_URL_SCHEME_RE = re.compile(rf"(?<![A-Za-z0-9+.-])({_SCHEME_PATTERN})")
_NESTED_SCHEME_RE = re.compile(rf"(?<=[/?#&=,;])({_SCHEME_PATTERN})")
_URL_RE = re.compile(rf"(?<![A-Za-z0-9+.-])({_SCHEME_PATTERN})([^\s<>\"']+)")
_HOST_PORT_HEAD_RE = re.compile(
    r"\A(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+):([0-9]{1,5})\Z",
    re.ASCII,
)
_HOST_LABEL_AFTER_AT_RE = re.compile(
    r"\A(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9_])?)(?::([0-9]{1,5}))?\Z",
    re.ASCII,
)
_SECRET_QUERY_RE = re.compile(
    r"([?&#](?:access[-_]?token|id[-_]?token|refresh[-_]?token|auth[-_]?token|api[-_]?token|"
    r"session[-_]?token|oauth[-_]?token|csrf[-_]?token|bearer[-_]?token|bot[-_]?token|"
    r"gh[-_]?token|github[-_]?token|gitlab[-_]?token|token|api[-_]?key|apikey|x[-_]?api[-_]?key|"
    r"client[-_]?secret|webhook[-_]?secret|signing[-_]?secret|private[-_]?key|secret|"
    r"password|passwd|pwd|pass|authorization|auth|signature|sig|"
    r"x[-_]amz[-_]signature|x[-_]amz[-_]security[-_]token|x[-_]amz[-_]credential|"
    r"x[-_]goog[-_]signature|x[-_]goog[-_]credential|jwt|session[-_]?id|sessionid|bearer|key)=)"
    r"([^&#\s\"'<>]+)",
    re.IGNORECASE,
)


def _check_safe_string(value: object, *, label: str) -> str:
    if type(value) is not str or not value:
        raise ValueError(f"invalid {label}: must be a non-empty string")
    if value.startswith("-"):
        raise ValueError(f"invalid {label}: must not start with '-'")
    for ch in value:
        if ch == "\x00":
            raise ValueError(f"invalid {label}: contains NUL byte")
        if ch.isspace():
            raise ValueError(f"invalid {label}: contains whitespace")
        if unicodedata.category(ch) in _DISALLOWED_CATEGORIES:
            raise ValueError(f"invalid {label}: contains disallowed control or format characters")
    return value


def _is_numeric_port_str(port_str: str) -> bool:
    return bool(_PORT_RE.fullmatch(port_str)) and 1 <= int(port_str) <= 65535


def _is_valid_port_str(port_str: str) -> bool:
    return _is_numeric_port_str(port_str) and not port_str.startswith("0")


def _validate_pkg(pkg: object, *, label: str = "package") -> str:
    text = _check_safe_string(pkg, label=label)
    if len(text) > _MAX_PKG_LEN:
        raise ValueError(f"invalid {label}: exceeds maximum length {_MAX_PKG_LEN}")
    if ".." in text or not _PKG_RE.fullmatch(text):
        raise ValueError(f"invalid {label}: must be a valid Android package name")
    return text


def _parse_target(target: object) -> tuple[str, int]:
    text = _check_safe_string(target, label="target")
    if len(text) > _MAX_TARGET_LEN:
        raise ValueError(f"invalid target: exceeds maximum length {_MAX_TARGET_LEN}")

    if text.startswith("["):
        host_part, sep, port_str = text[1:].partition("]:")
        if not sep or not host_part or "[" in host_part or "]" in host_part or "%" in host_part or ":" not in host_part:
            raise ValueError("invalid target: expected bracketed IPv6 host:port")
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise ValueError("invalid target: invalid IPv6 address") from exc
    else:
        if text.count(":") != 1:
            raise ValueError("invalid target: expected host:port (bracket IPv6 literals)")
        host_part, port_str = text.split(":", 1)
        if not host_part:
            raise ValueError("invalid target: empty host")
        if _IPV4_CANDIDATE_RE.fullmatch(host_part):
            try:
                addr = ipaddress.IPv4Address(host_part)
            except ValueError as exc:
                raise ValueError("invalid target: invalid IPv4 address") from exc
            if str(addr) != host_part:
                raise ValueError("invalid target: invalid IPv4 address")
        else:
            if (
                len(host_part) > _MAX_HOSTNAME_LEN
                or ".." in host_part
                or not _HOSTNAME_RE.fullmatch(host_part)
                or host_part.rsplit(".", 1)[-1].isdigit()
            ):
                raise ValueError("invalid target: invalid hostname")

    if not _is_valid_port_str(port_str):
        raise ValueError("invalid target: port must be 1..65535")
    return host_part, int(port_str)


def _validate_target(target: object) -> str:
    _parse_target(target)
    assert type(target) is str
    return target


def _validate_device_id(value: object, *, label: str) -> str:
    text = _check_safe_string(value, label=label)
    if ":" in text:
        _parse_target(text)
        return text
    if len(text) > _MAX_SERIAL_LEN:
        raise ValueError(f"invalid {label}: exceeds maximum length {_MAX_SERIAL_LEN}")
    if ".." in text or not _SERIAL_RE.fullmatch(text):
        raise ValueError(f"invalid {label}: contains disallowed characters")
    return text


def _validate_peer(peer: object) -> str:
    return _validate_device_id(peer, label="peer")


def _validate_serial(serial: object) -> str:
    return _validate_device_id(serial, label="serial")


def _is_qualified_host(host_candidate: str, port_group: str | None) -> bool:
    return (
        "." in host_candidate
        or host_candidate.startswith("[")
        or port_group is not None
        or host_candidate.lower() == "localhost"
    )


def _find_slash_password_at(
    before_qf: str,
    start: int,
    *,
    skip_slash_at: bool = False,
    require_qualified: bool = False,
    allow_unqualified_slash_at: bool = False,
) -> int | None:
    pos = start
    while True:
        at = before_qf.find("@", pos)
        if at == -1:
            return None
        host_end = before_qf.find("/", at + 1)
        next_at = before_qf.find("@", at + 1)
        if next_at != -1 and (host_end == -1 or next_at < host_end):
            pos = next_at
            continue
        raw_host = before_qf[at + 1 : host_end] if host_end != -1 else before_qf[at + 1 :]
        host_candidate = raw_host.rstrip(".,;:)]")
        hm = _HOST_LABEL_AFTER_AT_RE.fullmatch(host_candidate)
        if hm and (hm.group(1) is None or _is_numeric_port_str(hm.group(1))):
            qualified = _is_qualified_host(host_candidate, hm.group(1))
            if require_qualified and not qualified:
                pos = at + 1
                continue
            if skip_slash_at and (before_qf[at - 1] == "/" or not qualified):
                pos = at + 1
                continue
            if before_qf[at - 1] != "/" or qualified or allow_unqualified_slash_at:
                return at
        pos = at + 1


def _split_url_segments(scheme: str, rest: str) -> list[tuple[str, str, str]]:
    """Split a URL token into (scheme, body, trailing_sep) chunks in linear time."""
    segments: list[tuple[str, str, str]] = []
    cur_scheme = scheme
    pos = 0
    rest_len = len(rest)
    has_scheme = "://" in rest
    while pos <= rest_len:
        if not has_scheme:
            segments.append((cur_scheme, rest[pos:], ""))
            break
        m = _NESTED_SCHEME_RE.search(rest, pos)
        slash = rest.find("/", pos)
        if slash != -1 and (m is None or slash < m.start()):
            head = rest[pos:slash]
            if ":" not in head and "@" not in head and _is_qualified_host(head, None):
                m2 = _URL_SCHEME_RE.search(rest, slash)
                if m2 is not None and (m is None or m2.start() < m.start()):
                    m = m2
        if m is None:
            segments.append((cur_scheme, rest[pos:], ""))
            break
        split_at = m.start()
        sep = ""
        if split_at > pos and rest[split_at - 1] in ",;":
            sep = rest[split_at - 1]
            split_at -= 1
        segments.append((cur_scheme, rest[pos:split_at], sep))
        cur_scheme = m.group(1)
        pos = m.end()
    return segments


def _redact_secret_query(text: str) -> str:
    if "=" in text and ("?" in text or "&" in text or "#" in text):
        return _SECRET_QUERY_RE.sub(r"\1***", text)
    return text


def _redact_single_url(scheme: str, rest: str) -> str:
    if "@" not in rest:
        return f"{scheme}{_redact_secret_query(rest)}"

    slash = rest.find("/")
    query = rest.find("?")
    frag = rest.find("#")
    qf_candidates = [idx for idx in (query, frag) if idx != -1]
    qf_start = min(qf_candidates) if qf_candidates else -1
    auth_candidates = [idx for idx in (slash, query, frag) if idx != -1]
    auth_end = min(auth_candidates) if auth_candidates else len(rest)

    # Standard RFC authority userinfo: scheme://userinfo@host[:port]...
    if "@" in rest[:auth_end]:
        at = rest.rfind("@", 0, auth_end)
        after_auth = rest[at + 1 : auth_end]
        hm = _HOST_LABEL_AFTER_AT_RE.fullmatch(after_auth)
        after_qualified = bool(
            hm
            and (hm.group(1) is None or _is_numeric_port_str(hm.group(1)))
            and _is_qualified_host(after_auth, hm.group(1))
        )
        # Handle passwords containing both '@' and '/' (e.g. user:p@ss/word@host/path).
        if not after_qualified and ":" in rest[:at] and slash != -1:
            before_qf = rest[:qf_start] if qf_start != -1 else rest
            if "@" in before_qf[slash:]:
                slash_at = _find_slash_password_at(before_qf, slash)
                if slash_at is not None:
                    return f"{scheme}***@{_redact_secret_query(rest[slash_at + 1 :])}"
        return f"{scheme}***@{_redact_secret_query(rest[at + 1 :])}"

    # Non-RFC userinfo with '/' in password (e.g. https://user:pa/ss@host/path).
    # Stop at '?'/'#' so query/fragment emails stay intact, and preserve '/@user' paths.
    if slash == -1:
        return f"{scheme}{_redact_secret_query(rest)}"
    before_qf = rest[:qf_start] if qf_start != -1 else rest
    if "@" not in before_qf:
        return f"{scheme}{_redact_secret_query(rest)}"
    head = rest[:slash]
    if ":" not in head:
        if _is_qualified_host(head, None):
            return f"{scheme}{_redact_secret_query(rest)}"
        slash_at = _find_slash_password_at(before_qf, slash, require_qualified=True)
        if slash_at is not None:
            return f"{scheme}***@{_redact_secret_query(rest[slash_at + 1 :])}"
        return f"{scheme}{_redact_secret_query(rest)}"

    head_port_match = _HOST_PORT_HEAD_RE.fullmatch(head)
    is_host_port_head = False
    has_invalid_head_port = False
    if head_port_match:
        if _is_valid_port_str(head_port_match.group(1)):
            host_only = head.rsplit(":", 1)[0]
            is_host_port_head = host_only.startswith("[") or host_only.lower() == "localhost" or "." in host_only
        else:
            has_invalid_head_port = True
    if is_host_port_head and rest[slash:].startswith("/@"):
        next_slash = before_qf.find("/", slash + 2)
        raw_after = before_qf[slash + 2 : next_slash] if next_slash != -1 else before_qf[slash + 2 :]
        cand = raw_after.rstrip(".,;:)]")
        hm = _HOST_LABEL_AFTER_AT_RE.fullmatch(cand)
        if hm and (hm.group(1) is None or _is_numeric_port_str(hm.group(1))) and _is_qualified_host(cand, hm.group(1)):
            return f"{scheme}***@{_redact_secret_query(rest[slash + 2 :])}"
        return f"{scheme}{_redact_secret_query(rest)}"

    slash_at = _find_slash_password_at(
        before_qf,
        slash,
        skip_slash_at=is_host_port_head,
        allow_unqualified_slash_at=has_invalid_head_port,
    )
    if slash_at is not None:
        return f"{scheme}***@{_redact_secret_query(rest[slash_at + 1 :])}"
    return f"{scheme}{_redact_secret_query(rest)}"


def _redact_url_match(match: re.Match[str]) -> str:
    segments = _split_url_segments(match.group(1), match.group(2))
    return "".join(f"{_redact_single_url(seg_scheme, seg_rest)}{sep}" for seg_scheme, seg_rest, sep in segments)


def _cap_output(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    if max_len <= len(_TRUNCATED_MARKER):
        return text[:max_len]
    return text[: max_len - len(_TRUNCATED_MARKER)] + _TRUNCATED_MARKER


def _sanitize_output(text: Any, *, max_len: int = _MAX_OUTPUT_LEN, preserve_newlines: bool = True) -> str:
    if text is None:
        return ""
    if isinstance(text, (bytes, bytearray)):
        raw_limit = _MAX_RAW_OUTPUT_LEN * 4
        chunk = text if len(text) <= raw_limit else text[:raw_limit]
        raw_text = chunk.decode("utf-8", errors="replace")
    elif type(text) is str:
        raw_text = text
    else:
        raw_text = str(text)
    raw = raw_text if len(raw_text) <= _MAX_RAW_OUTPUT_LEN else raw_text[:_MAX_RAW_OUTPUT_LEN]
    raw = raw.replace("\r\n", "\n")
    stripped = _ANSI_RE.sub("", raw)
    cleaned_chars: list[str] = []
    for ch in stripped:
        if ch == "\n":
            if preserve_newlines:
                cleaned_chars.append(ch)
            continue
        if unicodedata.category(ch) in _DISALLOWED_CATEGORIES:
            continue
        cleaned_chars.append(ch)
    redacted = _URL_RE.sub(_redact_url_match, "".join(cleaned_chars))
    return _cap_output(redacted, max_len)


def _resolve_pkg(serial: str) -> str | None:
    serial = _validate_serial(serial)
    candidates = (PKG,) if PKG_OVERRIDE is not None else (DEFAULT_PKG, DEBUG_PKG)
    for pkg in dict.fromkeys(candidates):
        _validate_pkg(pkg, label="package")
        if adb.package_installed(serial, pkg):
            return pkg
    return None


def _external_files_path(pkg: str) -> str:
    pkg = _validate_pkg(pkg, label="package")
    return f"/sdcard/Android/data/{pkg}/files/{FILE_NAME}"


def provision(serial: str, targets: list[str], remind: bool = True) -> int:
    serial = _validate_serial(serial)
    validated_targets = [_validate_target(t) for t in targets]
    shizuku_pkg = _validate_pkg(SHIZUKU_PKG, label="SHIZUKU_PKG")

    pkg = _resolve_pkg(serial)
    if not pkg:
        pkg_label = _sanitize_output(str(PKG), preserve_newlines=False)
        sys.stderr.write(f"ERROR: native-agent not installed on {_sanitize_output(serial)} ({pkg_label})\n")
        return 1

    payload = json.dumps(
        {"targets": validated_targets, "shizuku_pkg": shizuku_pkg},
        indent=2,
        allow_nan=False,
        ensure_ascii=True,
    )

    staging_q = shlex.quote(STAGING)
    pkg_q = shlex.quote(pkg)
    file_q = shlex.quote(f"files/{FILE_NAME}")
    inner_cmd = f"cat {staging_q} > {file_q}"
    ext = _external_files_path(pkg)
    ext_dir_q = shlex.quote(f"/sdcard/Android/data/{pkg}/files")
    ext_q = shlex.quote(ext)

    ok_private = False
    ok_external = False
    primary_exc = False
    # Stage in a world-accessible tmp dir first (adb push can't always write
    # app-scoped dirs directly on Android 11+); always clean up STAGING.
    try:
        push = adb.adb(serial, "shell", f"cat > {staging_q}", input_text=payload)
        if push.returncode != 0:
            detail = _sanitize_output((push.stderr or "").strip())
            sys.stderr.write(f"ERROR: staging write failed: {detail}\n")
            return 1

        # Preferred: app-private files dir via run-as (works on the debuggable build).
        runas = adb.adb(
            serial,
            "shell",
            f"run-as {pkg_q} sh -c {shlex.quote(inner_cmd)} && echo OK",
        )
        if "OK" in (runas.stdout or ""):
            ok_private = True

        # Always also write the external files-dir copy as a fallback the app can
        # read even on a non-debuggable build.
        adb.adb(serial, "shell", f"mkdir -p {ext_dir_q}")
        ext_res = adb.adb(serial, "shell", f"cp {staging_q} {ext_q} && echo OK")
        ok_external = "OK" in (ext_res.stdout or "")
    except BaseException:
        primary_exc = True
        raise
    finally:
        try:
            adb.adb(serial, "shell", f"rm -f {staging_q}")
        except (OSError, subprocess.SubprocessError, RuntimeError):
            pass
        except BaseException:
            if not primary_exc:
                raise

    if not ok_private and not ok_external:
        sys.stderr.write(
            f"ERROR: could not write peer.json to either app-private (run-as) or external ({_sanitize_output(ext)}) files dir\n"
        )
        return 1

    where = []
    if ok_private:
        where.append("filesDir (run-as)")
    if ok_external:
        where.append(ext)
    print(
        f"peer.json provisioned on {_sanitize_output(serial)} pkg={_sanitize_output(pkg)} -> "
        f"{', '.join(_sanitize_output(w) for w in where)}"
    )
    print(f"  targets={validated_targets} shizuku_pkg={_sanitize_output(shizuku_pkg)}")
    if remind:
        for t in validated_targets:
            set_target_reminder(t)
    return 0


# Agent ids whose external files dir the target reminder marker may live in.
AGENT_PKGS = ("org.stayturgid.agent", "org.stayturgid.agent.debug")
REMINDER_FILE = "authorize_reminder"


def set_target_reminder(target: str) -> None:
    """Best-effort: drop the 'approve the Allow dialog' marker on a target device
    so its own agent nags the operator standing at it. The peer clears the marker
    automatically over the authorized connection once peer-start succeeds.

    ``target`` is the Tailscale ``host:port`` the *peer* device uses to reach it
    (matches the on-device ``PeerConfig.targets`` schema) — the Mac itself is
    frequently only USB-serial-reachable to that same physical device. Reverse-
    lookup the devices.conf alias for this host so we resolve via whatever adb
    transport the Mac actually has (USB when online, else LAN/Tailscale),
    instead of assuming the peer's Tailscale endpoint is Mac-adb-reachable too.
    """
    host, _port = _parse_target(target)
    alias = adb.alias_for_host(host)
    if alias is not None:
        alias = _validate_device_id(alias, label="alias")
        resolved_target = _validate_serial(adb.resolve_target(alias))
    else:
        resolved_target = _validate_serial(target)
    if ":" in resolved_target:
        # Only a network endpoint needs an explicit `adb connect`; a resolved
        # USB serial is already a live adb transport.
        try:
            adb.run([adb.adb_bin(), "connect", resolved_target], timeout=15)
        except Exception:  # noqa: BLE001
            pass
    ok = False
    reminder_rel_q = shlex.quote(f"files/{REMINDER_FILE}")
    for pkg in AGENT_PKGS:
        _validate_pkg(pkg, label="package")
        pkg_q = shlex.quote(pkg)
        ext_dir_q = shlex.quote(f"/sdcard/Android/data/{pkg}/files")
        ext_file_q = shlex.quote(f"/sdcard/Android/data/{pkg}/files/{REMINDER_FILE}")
        r = adb.adb(
            resolved_target,
            "shell",
            f"run-as {pkg_q} touch {reminder_rel_q} 2>/dev/null || "
            f"(mkdir -p {ext_dir_q} && : > {ext_file_q}) && echo OK",
        )
        if "OK" in (r.stdout or ""):
            ok = True
    safe_target = _sanitize_output(resolved_target)
    if ok:
        print(f"  target reminder set on {safe_target} (agent there will prompt to approve)")
    else:
        print(f"  note: could not set target reminder on {safe_target} (adb-unreachable?) — skipping")


def trigger_start(serial: str) -> int:
    serial = _validate_serial(serial)
    pkg = _resolve_pkg(serial)
    if not pkg:
        sys.stderr.write(f"ERROR: native-agent not installed on {_sanitize_output(serial)}\n")
        return 1
    # Broadcast (not an activity) so the trigger never foregrounds the app UI;
    # PeerStartReceiver forwards to the already-running HostService FGS.
    action_q = shlex.quote(PEER_START_ACTION)
    component_q = shlex.quote(f"{pkg}/{PEER_START_RECEIVER}")
    r = adb.adb(
        serial,
        "shell",
        f"am broadcast -a {action_q} -n {component_q}",
    )
    if r.returncode != 0 or "Broadcast completed" not in (r.stdout or ""):
        raw_err = (r.stderr or r.stdout or "").strip()
        clean_err = _sanitize_output(raw_err) or "am broadcast failed"
        sys.stderr.write(f"{clean_err}\n")
        return 1
    print(f"peer-start triggered on {_sanitize_output(serial)} — watch the TARGET for a one-time")
    print("  'Always allow' ADB dialog (first connect with the agent's key),")
    print(f"  then check peerstart.log under /sdcard/Android/data/{_sanitize_output(pkg)}/files/")
    return 0


def show(serial: str) -> int:
    serial = _validate_serial(serial)
    pkg = _resolve_pkg(serial)
    if not pkg:
        sys.stderr.write(f"ERROR: native-agent not installed on {_sanitize_output(serial)}\n")
        return 1
    pkg_q = shlex.quote(pkg)
    file_q = shlex.quote(f"files/{FILE_NAME}")
    ext_q = shlex.quote(_external_files_path(pkg))
    log_q = shlex.quote(f"/sdcard/Android/data/{pkg}/files/peerstart.log")
    private = adb.adb(serial, "shell", f"run-as {pkg_q} cat {file_q} 2>/dev/null")
    ext = adb.adb(serial, "shell", f"cat {ext_q} 2>/dev/null")
    print(f"[filesDir]  {_sanitize_output((private.stdout or '').strip()) or '(none)'}")
    print(f"[external]  {_sanitize_output((ext.stdout or '').strip()) or '(none)'}")
    log = adb.adb(
        serial,
        "shell",
        f"tail -5 {log_q} 2>/dev/null",
    )
    clean_log = _sanitize_output((log.stdout or "").rstrip())
    if clean_log.strip():
        print("[peerstart.log tail]")
        print(clean_log)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("peer", help="peer device host/alias/serial (the device that runs the starter)")
    p.add_argument("targets", nargs="*", help="Fire-OS target(s) as host:port (adbd, e.g. 100.x.x.x:5555)")
    p.add_argument("--start", action="store_true", help="trigger a peer-start immediately after provisioning")
    p.add_argument("--show", action="store_true", help="print current peer.json + peerstart.log, do nothing else")
    p.add_argument(
        "--no-remind",
        action="store_true",
        help="do not set the 'approve on target' reminder marker on the target device(s)",
    )
    try:
        args = p.parse_args(argv)
        peer = _validate_peer(args.peer)
        targets = [_validate_target(t) for t in args.targets]
        serial = _validate_serial(adb.resolve_target(peer))

        if args.show:
            return show(serial)

        if not targets:
            # --start with no targets = trigger only (re-uses the already-provisioned
            # peer.json). Otherwise there is nothing to do.
            if args.start:
                return trigger_start(serial)
            sys.stderr.write("ERROR: need at least one target (host:port), or use --start / --show\n")
            return 2

        rc = provision(serial, targets, remind=not args.no_remind)
        if rc != 0:
            return rc
        if args.start:
            return trigger_start(serial)
        return 0
    except KeyboardInterrupt:
        sys.stderr.write("ERROR: interrupted\n")
        return 130
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {_sanitize_output(str(exc), preserve_newlines=False)}\n")
        return 2
    except subprocess.TimeoutExpired as exc:
        sys.stderr.write(f"ERROR: command timed out: {_sanitize_output(str(exc), preserve_newlines=False)}\n")
        return 1
    except OSError as exc:
        sys.stderr.write(f"ERROR: {_sanitize_output(str(exc), preserve_newlines=False)}\n")
        return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
