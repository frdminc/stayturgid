#!/usr/bin/python
# -*- coding: utf-8 -*-
# @heals: SHIZUKU-SERVER-CURRENT

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: shizuku_start
short_description: Start Shizuku on a device via ADB and apply fleet profile
description:
  - Starts the Shizuku daemon on an Android device over ADB.
  - First tries HEADLESS_START broadcast.
  - Falls back to direct libshizuku.so native launch.
  - While Shizuku reports that its own ADB authorisation dialog went
    unanswered (HEADLESS_STATUS ends with C(AUTH_UNANSWERED), or
    HEADLESS_START answers result 4) HEADLESS_START is withheld, so the module
    skips it and goes straight to the native launch, which runs from the
    already-authorised adb shell and offers no key. It never sends
    C(--ez force true). The run returns C(auth_unanswered=true) with the real
    outcome and warns, because Shizuku cannot recover by itself until an
    operator at the phone taps Attempt now.
  - Applies the fleet profile after start and reconciles it on every run.
  - Verifies the daemon is running and port 5555 is reachable.
  - Restarts a running server that started before the installed package was
    last updated (C(adb install -r) leaves the uid-shell server running the
    old code).
  - Idempotent with respect to the Shizuku daemon itself.
options:
  device:
    description: ADB device serial.
    type: str
    required: true
  shizuku_pkg:
    description: Shizuku package name.
    type: str
    default: moe.shizuku.privileged.api
  connect:
    description: Run C(adb connect) before other operations.
    type: bool
    default: true
  fleet_profile:
    description: Fleet profile JSON to apply after start.
    type: dict
  start_timeout:
    description: Maximum seconds to wait for Shizuku to come up.
    type: int
    default: 15
  fail_on_auth_unanswered:
    description: >-
      Fail the task, rather than warn, when Shizuku reports its ADB
      authorisation dialog unanswered, whatever the server's state.
    type: bool
    default: false
"""

EXAMPLES = r"""
- name: Start Shizuku and apply fleet profile
  stayturgid.android_common.shizuku_start:
    device: "{{ adb_target }}"
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: True when Shizuku was started or a stale server was restarted.
  type: bool
shizuku:
  description: Final Shizuku state (up / down / starting / already_up / up_no_port).
  type: str
start_method:
  description: >-
    How Shizuku was started (headless / native / already_up /
    already_starting / restarted_stale; in check mode would_start /
    would_restart_stale).
  type: str
auth_unanswered:
  description: >-
    True when Shizuku reported its ADB authorisation dialog unanswered during
    the run. Any start was native; the server may well be up, but Shizuku's
    own recovery stays withheld until an operator taps Attempt now.
  type: bool
server_stale:
  description: >-
    Whether the server found running started before the package's
    lastUpdateTime (yes / no / unknown). Unknown never restarts anything.
  type: str
server_started:
  description: Epoch seconds the running server started, by the phone's clock, or null.
  type: int
package_updated:
  description: Epoch seconds of the package's lastUpdateTime, by the phone's clock, or null.
  type: int
port5555:
  description: Whether port 5555 is open after start.
  type: str
fleet_profile_reconciled:
  description: >-
    True when the fleet profile (watchdog, tcp_mode, etc.) was successfully
    (re-)pushed and applied this run. The app defaults C(watchdog) to false,
    and it is only ever set by this profile — reconciling it on every run
    (not just on a cold start) keeps a device from silently drifting out of
    its self-healing configuration.
  type: bool
fleet_profile_result:
  description: >-
    The app's own record of this run's apply, read back from
    C(files/fleet/last-apply.json) (schema, ts, success, applied, skipped,
    errors, message, profile_sha256, source, app_version). The string
    C(unreported) when no result newer than the apply appeared (an app build
    that predates the file, or the apply never ran). The task fails when the
    record says C(success=false).
  type: raw
"""

import json
import math
import os
import re
import shlex
import stat
import tempfile
import time
import unicodedata
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    adb_shell,
    normalize_adb_output,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_SLOW_TIMEOUT,
    run_command_with_timeout,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.android_common.plugins.module_utils.shizuku_lifecycle import (
    SHIZUKU_START_WITHHELD_MSG,
    resolve_apk,
    start_native,
    start_withheld,
    status_auth_unanswered,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.shizuku_staleness import (
    STALE_YES,
    parse_staleness,
    staleness_probe,
)

SHIZUKU_PKG = "moe.shizuku.privileged.api"
HEADLESS_RECEIVER = SHIZUKU_PKG + "/af.shizuku.manager.receiver.HeadlessStartStopReceiver"
HEADLESS_START = "moe.shizuku.privileged.api.HEADLESS_START"
HEADLESS_STOP = "moe.shizuku.privileged.api.HEADLESS_STOP"
HEADLESS_STATUS = "moe.shizuku.privileged.api.HEADLESS_STATUS"
STOP_TIMEOUT = 10
START_WITHHELD = "withheld"
APPLY_FLEET = "moe.shizuku.privileged.api.APPLY_FLEET_PROFILE"
FLEET_ACTIVITY = "moe.shizuku.privileged.api/af.shizuku.manager.fleet.FleetProfileActivity"
FLEET_PROFILE_PATH = "/data/local/tmp/shizuku-fleet.json"
# ShizukuTendCF only reads a profile from its own files dirs (it refuses any
# other path with "Profile must be under ..."), so the pushed file is copied
# here before the apply. adb shell can write this dir; other apps cannot.
FLEET_APPLY_DIR = "/sdcard/Android/data/%s/files" % SHIZUKU_PKG
FLEET_APPLY_PATH = FLEET_APPLY_DIR + "/shizuku-fleet.json"
# `am start` exits 0 whatever the apply did and the silent apply shows nothing,
# so the app's result file (FleetApplyReport.kt) is the only record of the
# outcome. Same file fleet_health.HEALTH_GATHER reads.
FLEET_RESULT_PATH = FLEET_APPLY_DIR + "/fleet/last-apply.json"
FLEET_RESULT_TIMEOUT = 10
FLEET_RESULT_UNREPORTED = "unreported"

DEFAULT_FLEET_PROFILE = {
    "mode": "adb",
    "start_on_boot": True,
    "tcp_mode": True,
    "tcp_port": 5555,
    "watchdog": True,
}

# --- Security bounds & validators ---

MAX_START_TIMEOUT = 600
MAX_DEVICE_LEN = 255
MAX_PKG_LEN = 255
MAX_APK_PATH_LEN = 1024
MAX_TMPDIR_LEN = 4096
MAX_JSON_BYTES = 65536
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 4096
MAX_JSON_INT_DIGITS = 100
_MAX_JSON_ABS_INT = 10**MAX_JSON_INT_DIGITS
MAX_PROFILE_KEY_LEN = 256
MAX_PROFILE_STR_LEN = 8192
MAX_EPOCH_DIGITS = 18
MAX_EPOCH_VALUE = 10**12
MAX_DIAGNOSTIC_LEN = 4096
_REDACTED = "[REDACTED]"
_TRUNC_SUFFIX = "...[truncated]"

_FORBIDDEN_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_DEVICE_STANDARD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}\Z")
_DEVICE_IPV6_RE = re.compile(r"^\[[0-9A-Fa-f:]{2,45}\](?::([0-9]{1,5}))?\Z")
_ANDROID_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+\Z")
_APK_PATH_RE = re.compile(r"^/[A-Za-z0-9._/~=+-]+\.apk\Z")


def _has_forbidden_chars(text: str) -> bool:
    """True if *text* contains any C0/C1 control (including \\t/\\n/\\r/NUL/ESC), DEL, or Cc/Cf/Cs/Zl/Zp."""
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS:
            return True
    return False


def _validate_device(device: object) -> str:
    if type(device) is not str:
        raise ValueError("device must be a str")
    if not device or len(device) > MAX_DEVICE_LEN or device != device.strip():
        raise ValueError("device must be a non-empty trimmed string within length limit")
    if _has_forbidden_chars(device):
        raise ValueError("device contains forbidden control or invisible characters")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in device:
        raise ValueError("device must not contain '..'")
    if _DEVICE_STANDARD_RE.match(device):
        return device
    m_v6 = _DEVICE_IPV6_RE.match(device)
    if m_v6:
        port_s = m_v6.group(1)
        if port_s is None or 1 <= int(port_s) <= 65535:
            return device
    raise ValueError("device is not a valid ADB serial or host:port")


def _validate_package(pkg: object) -> str:
    if type(pkg) is not str:
        raise ValueError("shizuku_pkg must be a str")
    if not pkg or len(pkg) > MAX_PKG_LEN or pkg != pkg.strip():
        raise ValueError("shizuku_pkg must be a non-empty trimmed string within length limit")
    if _has_forbidden_chars(pkg):
        raise ValueError("shizuku_pkg contains forbidden control or invisible characters")
    if pkg.startswith("-"):
        raise ValueError("shizuku_pkg must not start with '-'")
    if not _ANDROID_PKG_RE.match(pkg):
        raise ValueError("shizuku_pkg is not a valid Android package name")
    return pkg


def _validate_timeout(
    value: object,
    name: str,
    *,
    allow_float: bool = True,
    minimum: int = 0,
    maximum: int = MAX_START_TIMEOUT,
) -> int | float:
    if type(value) is int:
        if value < minimum or value > maximum:
            raise ValueError("%s must be between %d and %d" % (name, minimum, maximum))
        return value
    if allow_float and type(value) is float:
        if not math.isfinite(value) or value < minimum or value > maximum:
            raise ValueError("%s must be a finite number between %d and %d" % (name, minimum, maximum))
        return 0.0 if value == 0.0 else value
    raise ValueError("%s must be an exact %s" % (name, "int or float" if allow_float else "int"))


def _validate_bool(value: object, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a bool" % name)
    return value


def _validate_since(since: object) -> int:
    if type(since) is not int or since < 0 or since > MAX_EPOCH_VALUE:
        raise ValueError("since must be a bounded non-negative int")
    return since


def _validate_tmpdir(tmpdir: object) -> str:
    if type(tmpdir) is not str:
        raise ValueError("tmpdir must be a str")
    if not tmpdir or len(tmpdir) > MAX_TMPDIR_LEN or tmpdir != tmpdir.strip():
        raise ValueError("tmpdir must be a non-empty trimmed path within length limit")
    if _has_forbidden_chars(tmpdir):
        raise ValueError("tmpdir contains forbidden control or invisible characters")
    if not tmpdir.startswith("/"):
        raise ValueError("tmpdir must be an absolute path")
    if any(part == ".." for part in tmpdir.split("/")):
        raise ValueError("tmpdir must not contain '..' path segments")
    try:
        st = os.lstat(tmpdir)
    except OSError as exc:
        raise ValueError("tmpdir is not accessible: %s" % exc)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("tmpdir must be a real non-symlink directory")
    return tmpdir


def _validate_apk_path(apk: object) -> str:
    if type(apk) is not str:
        raise ValueError("APK path must be a str")
    if not apk or len(apk) > MAX_APK_PATH_LEN or apk != apk.strip():
        raise ValueError("APK path must be a non-empty trimmed path within length limit")
    if _has_forbidden_chars(apk):
        raise ValueError("APK path contains forbidden control or invisible characters")
    if not apk.startswith("/") or any(part == ".." for part in apk.split("/")):
        raise ValueError("APK path must be an absolute path without '..' segments")
    if not _APK_PATH_RE.match(apk):
        raise ValueError("APK path contains disallowed characters")
    parent = apk.rsplit("/", 1)[0]
    if not parent or not parent.startswith("/"):
        raise ValueError("APK path must have an absolute parent directory")
    return apk


def _validate_fleet_profile(profile: object) -> dict[str, Any]:
    if not isinstance(profile, dict) or type(profile) is not dict:
        raise ValueError("fleet_profile must be a dict")
    stack: list[tuple[object, int]] = [(profile, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise ValueError("fleet_profile exceeds maximum node count")
        if depth > MAX_JSON_DEPTH:
            raise ValueError("fleet_profile exceeds maximum nesting depth")
        if isinstance(current, dict) and type(current) is dict:
            for key, val in current.items():
                if not isinstance(key, str) or type(key) is not str or not key or len(key) > MAX_PROFILE_KEY_LEN:
                    raise ValueError("fleet_profile keys must be bounded non-empty strings")
                if _has_forbidden_chars(key):
                    raise ValueError("fleet_profile key contains forbidden characters")
                stack.append((val, depth + 1))
        elif isinstance(current, list) and type(current) is list:
            for item in current:
                stack.append((item, depth + 1))
        elif isinstance(current, str) and type(current) is str:
            if len(current) > MAX_PROFILE_STR_LEN or _has_forbidden_chars(current):
                raise ValueError("fleet_profile string value is invalid or too long")
        elif isinstance(current, bool) and type(current) is bool:
            pass
        elif isinstance(current, int) and type(current) is int:
            if abs(current) >= _MAX_JSON_ABS_INT:
                raise ValueError("fleet_profile integer exceeds digit limit")
        elif isinstance(current, float) and type(current) is float:
            if not math.isfinite(current):
                raise ValueError("fleet_profile float must be finite")
        elif current is None:
            pass
        else:
            raise ValueError("fleet_profile contains unsupported value type")
    return profile


def _serialize_fleet_profile(profile: object) -> str:
    validated = _validate_fleet_profile(profile)
    content = json.dumps(validated, separators=(",", ":"), allow_nan=False)
    if len(content.encode("utf-8")) > MAX_JSON_BYTES:
        raise ValueError("fleet_profile exceeds maximum serialized size")
    return content


def _write_temp_fleet_profile(tmpdir: str, content: str) -> str:
    """Create a mode-0600 regular file in *tmpdir* with strict UTF-8 and fsync."""
    payload = content.encode("utf-8")
    fd, tmp_path = tempfile.mkstemp(dir=tmpdir, prefix="shizuku-fleet-", suffix=".json")
    closed = False
    try:
        os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("refusing non-regular or hardlinked temporary file")
        view = memoryview(payload)
        written = 0
        total = len(payload)
        while written < total:
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while staging fleet profile")
            written += n
        os.fsync(fd)
        os.close(fd)
        closed = True
        return tmp_path
    except BaseException:
        if not closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


# --- Strict iterative O(N) JSON pre-parser ---

_JSON_SIMPLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _scan_json_string(raw: str, start: int, *, decode: bool) -> tuple[int, str]:
    """Validate a JSON string starting at *start* ('\"') in O(len); rejects lone surrogates."""
    n = len(raw)
    i = start + 1
    parts: list[str] | None = [] if decode else None
    chunk_start = i
    while i < n:
        ch = raw[i]
        if ch == '"':
            if parts is not None:
                if chunk_start < i:
                    parts.append(raw[chunk_start:i])
                return i + 1, "".join(parts)
            return i + 1, ""
        code = ord(ch)
        if code < 0x20 or 0xD800 <= code <= 0xDFFF:
            raise ValueError("JSON string contains unescaped control or surrogate")
        if ch == "\\":
            if parts is not None and chunk_start < i:
                parts.append(raw[chunk_start:i])
            i += 1
            if i >= n:
                raise ValueError("unterminated JSON escape")
            esc = raw[i]
            mapped = _JSON_SIMPLE_ESCAPES.get(esc)
            if mapped is not None:
                if parts is not None:
                    parts.append(mapped)
                i += 1
                chunk_start = i
                continue
            if esc != "u":
                raise ValueError("invalid JSON escape sequence")
            if i + 4 >= n:
                raise ValueError("truncated unicode escape in JSON")
            hex4 = raw[i + 1 : i + 5]
            if not all(c in _HEX_DIGITS for c in hex4):
                raise ValueError("invalid hex digits in JSON unicode escape")
            unit = int(hex4, 16)
            i += 5
            if 0xDC00 <= unit <= 0xDFFF:
                raise ValueError("lone low UTF-16 surrogate in JSON")
            if 0xD800 <= unit <= 0xDBFF:
                if i + 5 >= n or raw[i] != "\\" or raw[i + 1] != "u":
                    raise ValueError("lone high UTF-16 surrogate in JSON")
                low_hex = raw[i + 2 : i + 6]
                if not all(c in _HEX_DIGITS for c in low_hex):
                    raise ValueError("invalid low surrogate hex in JSON")
                low_unit = int(low_hex, 16)
                if not (0xDC00 <= low_unit <= 0xDFFF):
                    raise ValueError("high surrogate not followed by low surrogate in JSON")
                if parts is not None:
                    parts.append(chr(0x10000 + ((unit - 0xD800) << 10) + (low_unit - 0xDC00)))
                i += 6
            elif parts is not None:
                parts.append(chr(unit))
            chunk_start = i
            continue
        i += 1
    raise ValueError("unterminated JSON string")


def _scan_json_number(raw: str, start: int, max_int_digits: int) -> int:
    """Validate an RFC 8259 number at *start* with int-digit and finite-float bounds."""
    n = len(raw)
    i = start
    if raw[i] == "-":
        i += 1
        if i >= n:
            raise ValueError("incomplete negative JSON number")
    if raw[i] == "0":
        i += 1
        int_digits = 1
    elif "1" <= raw[i] <= "9":
        int_start = i
        while i < n and "0" <= raw[i] <= "9":
            i += 1
        int_digits = i - int_start
    else:
        raise ValueError("invalid JSON number")
    if int_digits > max_int_digits:
        raise ValueError("JSON integer exceeds digit limit")
    is_float = False
    if i < n and raw[i] == ".":
        is_float = True
        i += 1
        frac_start = i
        while i < n and "0" <= raw[i] <= "9":
            i += 1
        if i == frac_start:
            raise ValueError("JSON number missing fractional digits")
    if i < n and raw[i] in ("e", "E"):
        is_float = True
        i += 1
        if i < n and raw[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= raw[i] <= "9":
            i += 1
        if i == exp_start:
            raise ValueError("JSON number missing exponent digits")
    if is_float:
        token = raw[start:i]
        if len(token) > max_int_digits + 64:
            raise ValueError("JSON float token exceeds length limit")
        if not math.isfinite(float(token)):
            raise ValueError("JSON float overflows to non-finite value")
    return i


def _reject_json_constant(token: str) -> Any:
    raise ValueError("non-standard JSON constant: %s" % token)


def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _reject_dup_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = val
    return out


def _loads_strict_json(
    raw_text: object,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_int_digits: int = MAX_JSON_INT_DIGITS,
) -> Any:
    """Iterative O(N) strict RFC 8259 JSON pre-validator + guarded decode."""
    if type(raw_text) is not str:
        raise ValueError("JSON input must be a str")
    if not raw_text or len(raw_text) > max_bytes:
        raise ValueError("JSON input is empty or exceeds size limit")
    try:
        encoded = raw_text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("JSON input contains lone surrogate") from exc
    if len(encoded) > max_bytes:
        raise ValueError("JSON input exceeds UTF-8 byte limit")

    n = len(raw_text)
    i = 0
    nodes = 0
    stack: list[tuple[str, set[str] | None]] = []
    # States: VALUE, ARR_VALUE_OR_END, OBJ_KEY_OR_END, OBJ_KEY, COLON, AFTER_VALUE
    expect = "VALUE"

    while True:
        while i < n and raw_text[i] in (" ", "\t", "\n", "\r"):
            i += 1
        if i >= n:
            break
        ch = raw_text[i]

        if expect == "AFTER_VALUE":
            if not stack:
                raise ValueError("unexpected trailing JSON data")
            kind = stack[-1][0]
            if ch == ",":
                i += 1
                expect = "OBJ_KEY" if kind == "obj" else "VALUE"
                continue
            if (kind == "obj" and ch == "}") or (kind == "arr" and ch == "]"):
                stack.pop()
                i += 1
                expect = "AFTER_VALUE"
                continue
            raise ValueError("expected ',' or closing delimiter in JSON")

        if expect == "COLON":
            if ch != ":":
                raise ValueError("expected ':' after JSON object key")
            i += 1
            expect = "VALUE"
            continue

        if expect == "OBJ_KEY_OR_END":
            if ch == "}":
                stack.pop()
                i += 1
                expect = "AFTER_VALUE"
                continue
            expect = "OBJ_KEY"

        if expect == "OBJ_KEY":
            if ch != '"':
                raise ValueError("expected string key in JSON object")
            i, key = _scan_json_string(raw_text, i, decode=True)
            seen = stack[-1][1]
            if seen is not None:
                if key in seen:
                    raise ValueError("duplicate key in JSON object")
                seen.add(key)
            expect = "COLON"
            continue

        if expect == "ARR_VALUE_OR_END":
            if ch == "]":
                stack.pop()
                i += 1
                expect = "AFTER_VALUE"
                continue
            expect = "VALUE"

        # expect == "VALUE"
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON exceeds maximum node count")
        if ch == "{":
            if len(stack) >= max_depth:
                raise ValueError("JSON exceeds maximum nesting depth")
            stack.append(("obj", set()))
            i += 1
            expect = "OBJ_KEY_OR_END"
        elif ch == "[":
            if len(stack) >= max_depth:
                raise ValueError("JSON exceeds maximum nesting depth")
            stack.append(("arr", None))
            i += 1
            expect = "ARR_VALUE_OR_END"
        elif ch == '"':
            i, _ = _scan_json_string(raw_text, i, decode=False)
            expect = "AFTER_VALUE"
        elif ch == "-" or ("0" <= ch <= "9"):
            i = _scan_json_number(raw_text, i, max_int_digits)
            expect = "AFTER_VALUE"
        elif raw_text.startswith("true", i):
            i += 4
            expect = "AFTER_VALUE"
        elif raw_text.startswith("false", i):
            i += 5
            expect = "AFTER_VALUE"
        elif raw_text.startswith("null", i):
            i += 4
            expect = "AFTER_VALUE"
        else:
            raise ValueError("invalid JSON value token")

    if stack or expect != "AFTER_VALUE":
        raise ValueError("incomplete JSON document")

    return json.loads(
        raw_text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_json_float,
        object_pairs_hook=_reject_dup_json_keys,
    )


# --- Day-1 O(N) idempotent diagnostic sanitizer ---

_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)?")
_ANSI_STR_RE = re.compile(r"(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c\x90\x98\x9e\x9f]*(?:\x1b\\|\x9c)?")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]{0,64}[ -/]{0,16}[@-~]")
_ANSI_TWO_RE = re.compile(r"\x1b[@-Z\\-_]")
_STRIP_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 -]{0,64}(?:PRIVATE KEY|KEY BLOCK)-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 -]{0,64}(?:PRIVATE KEY|KEY BLOCK)-----")
_PEM_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/= \t:-]{0,128}\Z")
_PPK_HEADER_RE = re.compile(
    r"^(?:PuTTY-User-Key-File-\d+|Encryption|Comment|Public-Lines|Key-Derivation|"
    r"Argon2-[A-Za-z]+|Private-Lines|Private-MAC|Private-Hash)[ \t]*:"
)
_PPK_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}\Z")

_HTTP_SECRET_HEADERS = frozenset(
    (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "api key",
        "x-auth-token",
        "auth-token",
        "x-access-token",
        "access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "csrf-token",
        "x-goog-api-key",
        "x-goog-signature",
        "x-goog-iam-authority-selector",
        "x-goog-iam-authorization-token",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
        "private-token",
        "x-gitlab-token",
        "x-github-token",
        "x-vault-token",
        "x-secret-key",
        "x-session-token",
        "x-session-id",
        "x-token",
        "x-signature",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-functions-key",
        "ocp-apim-subscription-key",
    )
)

_YAML_SECRET_KEYS = frozenset(
    (
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "secret_key",
        "secret-key",
        "client_secret",
        "client-secret",
        "api_key",
        "api-key",
        "api key",
        "apikey",
        "api_token",
        "api-token",
        "apitoken",
        "access_token",
        "access-token",
        "refresh_token",
        "refresh-token",
        "id_token",
        "id-token",
        "auth_token",
        "auth-token",
        "bearer_token",
        "bearer-token",
        "session_token",
        "session-token",
        "session_id",
        "session-id",
        "private_key",
        "private-key",
        "signing_key",
        "signing-key",
        "encryption_key",
        "encryption-key",
        "master_key",
        "master-key",
        "token",
        "authorization",
        "proxy_authorization",
        "proxy-authorization",
        "cookie",
        "set_cookie",
        "set-cookie",
        "credential",
        "credentials",
        "hmac",
        "signature",
        "x_goog_api_key",
        "x-goog-api-key",
        "x_goog_signature",
        "x-goog-signature",
        "x_amz_signature",
        "x-amz-signature",
        "x_amz_security_token",
        "x-amz-security-token",
        "private_token",
        "private-token",
        "otp",
        "totp",
        "auth_code",
        "auth-code",
        "jsessionid",
    )
)

_JSON_SECRET_KEYS = _YAML_SECRET_KEYS | _HTTP_SECRET_HEADERS

_SENSITIVE_PARAM_SET = frozenset(
    (
        "token",
        "access_token",
        "access-token",
        "refresh_token",
        "refresh-token",
        "id_token",
        "id-token",
        "auth_token",
        "auth-token",
        "api_token",
        "api-token",
        "bearer_token",
        "bearer-token",
        "session_token",
        "session-token",
        "csrf_token",
        "csrf-token",
        "xsrf_token",
        "xsrf-token",
        "private_token",
        "private-token",
        "oauth_token",
        "oauth_token_secret",
        "oauth_signature",
        "oauth_verifier",
        "api_key",
        "api-key",
        "apikey",
        "x_api_key",
        "x-api-key",
        "x_goog_api_key",
        "x-goog-api-key",
        "key",
        "secret",
        "secret_key",
        "secret-key",
        "client_secret",
        "client-secret",
        "private_key",
        "private-key",
        "signing_key",
        "signing-key",
        "master_key",
        "master-key",
        "access_key",
        "access-key",
        "aws_secret_access_key",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "cred",
        "credential",
        "credentials",
        "sig",
        "signature",
        "x_goog_sig",
        "x-goog-sig",
        "x_goog_signature",
        "x-goog-signature",
        "x_amz_signature",
        "x-amz-signature",
        "x_amz_security_token",
        "x-amz-security-token",
        "x_amz_credential",
        "x-amz-credential",
        "hmac",
        "authorization",
        "proxy_authorization",
        "proxy-authorization",
        "auth",
        "auth_code",
        "auth-code",
        "oauth_code",
        "verification_code",
        "cookie",
        "session",
        "session_id",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "sid",
        "connect.sid",
        "otp",
        "totp",
        "hotp",
        "mfa_code",
    )
)

_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?[1-9]?[+-]?(?:[ \t]+#.*)?\Z")
_HDR_NAME_NORM_WS_RE = re.compile(r"[ \t]+")
_JSON_KEY_COLON_RE = re.compile(r"""["'][ \t]{0,8}:""")
_QUOTED_CLI_HEADER_RE = re.compile(r"""(?:-H|--header)(?:=|[ \t]{1,8}|(?=["']))(["'])""")


def _compile_midline_hdr_re(headers: frozenset[str]) -> re.Pattern[str]:
    """Build a first-char/prefix-factored ASCII case-insensitive regex with C bitmap fast-path."""

    def _ci_lit(s: str) -> str:
        parts: list[str] = []
        for ch in s:
            if ch.isalpha():
                parts.append("[%s%s]" % (ch.upper(), ch.lower()))
            elif ch == " ":
                parts.append(r"[ \t]{1,8}")
            else:
                parts.append(re.escape(ch))
        return "".join(parts)

    by_first: dict[str, list[str]] = {}
    for h in sorted(headers, key=len, reverse=True):
        by_first.setdefault(h[0], []).append(h[1:])
    branches: list[str] = []
    for first, rests in sorted(by_first.items()):
        f_cls = "[%s%s]" % (first.upper(), first.lower())
        if first == "x" and all(r.startswith("-") for r in rests):
            branches.append(f_cls + "-(?:" + "|".join(_ci_lit(r[1:]) for r in rests) + ")")
        else:
            branches.append(f_cls + "(?:" + "|".join(_ci_lit(r) for r in rests) + ")")
    return re.compile("(?:" + "|".join(branches) + r")[ \t]{0,8}:")


_MIDLINE_HDR_RE = _compile_midline_hdr_re(_HTTP_SECRET_HEADERS)
_IDENT_CHAR_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_IDENT_DOT_CHAR_SET = _IDENT_CHAR_SET | frozenset(".")
_WORD_CHAR_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_ALNUM_CHAR_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_DER_LEFT_BLOCK_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_-")

_CLI_QUOTE_OR_SEP_RE = re.compile(r"""\"(?:\\.|[^\"\\\n])*\"?|'[^'\n]*'?|[;\n|&]+""")
_CLI_WRAPPER_CMDS = frozenset(("sudo", "env", "command", "nohup", "time", "timeout", "exec", "xargs"))
_CLI_CRED_U_CMDS = frozenset(
    (
        "curl",
        "http",
        "https",
        "xh",
        "wget",
        "mysql",
        "mariadb",
        "mysqldump",
        "psql",
        "pg_dump",
        "pg_restore",
        "mongo",
        "mongosh",
        "redis-cli",
        "ftp",
        "sftp",
        "lftp",
        "smbclient",
        "rpcclient",
        "ldapsearch",
        "ldapmodify",
        "ldapadd",
        "ldapdelete",
        "ldapwhoami",
        "mosquitto_pub",
        "mosquitto_sub",
        "ncftp",
        "rclone",
        "htpasswd",
        "ab",
        "siege",
        "wrk",
        "hey",
        "aria2c",
        "svn",
        "sqlcmd",
        "clickhouse-client",
        "influx",
    )
)
_CLI_NON_CRED_USER_CMDS = frozenset(
    (
        "adb",
        "am",
        "pm",
        "cmd",
        "content",
        "settings",
        "dumpsys",
        "appops",
        "su",
        "run-as",
        "systemctl",
        "pip",
        "pip3",
        "uv",
        "docker",
        "podman",
        "kubectl",
        "chown",
        "chmod",
        "id",
        "ps",
        "pgrep",
        "pkill",
        "kill",
        "killall",
        "crontab",
        "useradd",
        "usermod",
        "userdel",
    )
)
_CLI_NON_CRED_U_PREFIXES = ("python", "diff", "sort", "uniq", "grep", "git", "ls", "cp", "mv", "ln", "date", "tar")
_CLI_ALWAYS_SECRET_FLAGS = (
    r"--(?:token|bearer|oauth2-bearer|api-key|apikey|password|passwd|pass|secret|client-secret|"
    r"access-token|refresh-token|auth-token|private-key|proxy-user|proxy-pass|proxy-password|"
    r"basic-auth|credentials)"
)
_CLI_VAL_PAT = r"""(?:"(?:\\.|[^"\\\n])*"?|'[^'\n]*'?|[^\s"';|&]+)"""
_CLI_FLAG_ALL_UNQUOTED_RE = re.compile(
    r"(^|[^A-Za-z0-9_-])(" + _CLI_ALWAYS_SECRET_FLAGS + r"|--user|-[uU])(=|[ \t]{1,8}|(?<=-u|-U))[^\s\"';|&]+"
)
_CLI_FLAG_ALL_RE = re.compile(
    r"(" + _CLI_ALWAYS_SECRET_FLAGS + r"|--user|-[uU])"
    r"(?:(=)(" + _CLI_VAL_PAT + r")|"
    r"([ \t]{1,8})(" + _CLI_VAL_PAT + r")|"
    r"((?<=-u|-U)[^\s\"';|&]+))"
)
_CLI_FLAG_NO_SHORT_U_RE = re.compile(
    r"(" + _CLI_ALWAYS_SECRET_FLAGS + r"|--user)"
    r"(?:(=)(" + _CLI_VAL_PAT + r")|"
    r"([ \t]{1,8})(" + _CLI_VAL_PAT + r"))"
)
_CLI_FLAG_ONLY_ALWAYS_RE = re.compile(
    r"(" + _CLI_ALWAYS_SECRET_FLAGS + r")"
    r"(?:(=)(" + _CLI_VAL_PAT + r")|"
    r"([ \t]{1,8})(" + _CLI_VAL_PAT + r"))"
)
_CLI_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=[^\s]*\Z")
_CLI_WORD_RE = re.compile(r"""[^\s"';|&]+|"(?:\\.|[^"\\\n])*"?|'[^'\n]*'?""")

_RAW_URI_AT_RE = re.compile(r"(?<=[A-Za-z0-9+.-])://[^\s/?#\"'<>\\]*@")
_URI_MARKER_RE = re.compile(
    r"://|:\\/\\/|%3[Aa]%2[Ff]%2[Ff]|%253[Aa]%252[Ff]%252[Ff]|=//|=%2[Ff]%2[Ff]|=%252[Ff]%252[Ff]"
)
_RAW_AUTH_DELIM_RE = re.compile(r"""[\s/?#"'<>\\]""")
_RAW_URL_END_RE = re.compile(r"""[\s?#"'<>\\]""")
_ESC_AUTH_DELIM_RE = re.compile(r"""[\s/?#"'<>]|\\[/\\ntr"']""")
_ENC1_AUTH_DELIM_RE = re.compile(r"""[\s/?#"'<>\\&]|%(?:2[Ff02367]|3[Ff]|0[9AaDd]|5[Cc])""")
_ENC2_AUTH_DELIM_RE = re.compile(r"""[\s/?#"'<>\\&]|%(?:25)?(?:2[Ff02367]|3[Ff]|0[9AaDd]|5[Cc])""")
_PCT_DELIM_2 = frozenset(("3F", "26", "3B", "23", "20", "22", "27", "0A", "0D", "09", "2F", "3D"))

_BARE_AT_TOKEN_RE = re.compile(r"""[^\s"'<>(),;]+""")
_BENIGN_COLON_SCHEMES = frozenset(("mailto", "sip", "sips", "xmpp", "acct", "urn", "tel", "data", "javascript"))
_HOST_START_RE = re.compile(r"^[A-Za-z0-9\[]")

_AUTH_SCHEME_RE = re.compile(
    r"([Aa][Pp][Ii]-?[Kk][Ee][Yy]|[Xx]-[Aa][Pp][Ii]-[Kk][Ee][Yy]|"
    r"[Bb](?:[Ee][Aa][Rr][Ee][Rr]|[Aa][Ss][Ii][Cc]|[Oo][Tt])|"
    r"[Dd][Pp][Oo][Pp]|[Ss](?:[Ss][Ww][Ss]|[Pp][Ll][Uu][Nn][Kk])|"
    r"[Nn](?:[Ee][Gg][Oo][Tt][Ii][Aa][Tt][Ee]|[Tt][Ll][Mm])|"
    r"[Pp][Rr][Ii][Vv][Aa][Tt][Ee][Tt][Oo][Kk][Ee][Nn])"
    r"[ \t]{1,8}"
    r"(?:\[REDACTED\]|[A-Za-z0-9._~+/=:%$-]+)"
)
_AUTH_TOKEN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~+/=:%$-")
_DIGEST_AUTH_RE = re.compile(r"[Dd][Ii][Gg][Ee][Ss][Tt][ \t]{1,8}")
_DIGEST_AUTH_PARAMS = frozenset(
    (
        "username",
        "username*",
        "realm",
        "nonce",
        "uri",
        "response",
        "algorithm",
        "cnonce",
        "opaque",
        "qop",
        "nc",
        "userhash",
        "stale",
        "domain",
    )
)
_SMUG_PARAM_STOP_CHARS = frozenset(" \t\r\n&;#?\"'<>\\)([],{}")
_SMUG_AUTH_STOP_CHARS = frozenset(" \t\r\n\"'<>\\)([],;,{}")
_SMUG_SLASH_STOP_CHARS = frozenset(" \t\r\n&;#?\"'<>\\)([],{}")

_PARAM_CAND_RE = re.compile(r"(?:^|(?P<pre>[^A-Za-z0-9_.-]))(?P<key>[A-Za-z0-9_.-]{3,44})(?P<sep>=|%3[Dd]|%253[Dd])")
_PARAM_RAW_STOP_RE = re.compile(r"""[\s&;#?"'<>\\)]""")
_PARAM_MATRIX_STOP_RE = re.compile(r"""[\s&;#?"'<>\\)/]""")
_PARAM_ENC1_STOP_RE = re.compile(r"""[\s&;#?"'<>\\)]|%(?:2[02367]|3[BbFf]|0[9AaDd])""")
_PARAM_ENC2_STOP_RE = re.compile(r"""[\s&;#?"'<>\\)]|%(?:25)?(?:2[02367]|3[BbFf]|0[9AaDd])""")
_PARAM_AUTH_PREFIX_RE = re.compile(
    r"(?:[Bb][Ee][Aa][Rr][Ee][Rr]|[Bb][Aa][Ss][Ii][Cc]|[Dd][Ii][Gg][Ee][Ss][Tt])"
    r"(?:[ \t]{1,8}|%20|%2520|\+)(?:\[REDACTED\]|[^\s&;#?\"'<>\\)]+)"
)

# Split lookbehind-free, capturing-group-free token regexes so Python compiles fast first-char bitmaps
# and skips dot-bearing token scans entirely when '.' is absent.
_PLAIN_TOKENS_RE = re.compile(
    r"MII[A-Za-z0-9+/_-]{36,}={0,2}|MC4CAQA[A-Za-z0-9+/_-]{24,}={0,2}|"
    r"MIGHAgEA[A-Za-z0-9+/_-]{24,}={0,2}|MIH[A-Za-z0-9+/_-]{36,}={0,2}|"
    r"gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|"
    r"gl(?:pat|ptt|dt|rt|oas|ft|cbt|imt)-[A-Za-z0-9_-]{16,255}|"
    r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{30,64}|"
    r"xox(?:[baprs]|e\.xox[bp])-[A-Za-z0-9-]{10,255}|"
    r"pypi-[A-Za-z0-9_-]{16,256}|"
    r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}|"
    r"sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,256}|"
    r"npm_[A-Za-z0-9]{20,128}|hf_[A-Za-z0-9]{20,128}|"
    r"do[por]_v1_[a-fA-F0-9]{32,128}|dapi[a-fA-F0-9]{24,64}"
)
_DOT_TOKENS_RE = re.compile(
    r"ya29\.[0-9A-Za-z._-]{20,512}|"
    r"hv[sb]\.[A-Za-z0-9_-]{20,128}|"
    r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{10,256}|"
    r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/[0-9]{15,25}/[A-Za-z0-9_-]{20,128}|"
    r"[MNO][A-Za-z0-9_-]{17,32}\.[A-Za-z0-9_-]{5,10}\.[A-Za-z0-9_-]{20,64}|"
    r"mfa\.[A-Za-z0-9_-]{20,128}|"
    r"SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}|"
    r"eyJ[A-Za-z0-9_-]{6,512}\.[A-Za-z0-9_-]{6,2048}\.[A-Za-z0-9_-]{6,1024}"
)
_AWS_PREFIXES = ("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA")
_DER_PREFIXES = ("MII", "MC4CAQA", "MIGHAgEA", "MIH")


def _strip_ansi_and_controls(text: str) -> str:
    """Strip ANSI/C1/controls while preserving \\n and \\t for header/YAML folding."""
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    is_ascii = text.isascii()
    has_esc = "\x1b" in text
    if not has_esc and not is_ascii:
        has_esc = any(0x80 <= ord(c) <= 0x9F for c in text)
    if has_esc:
        text = _ANSI_OSC_RE.sub("", text)
        text = _ANSI_STR_RE.sub("", text)
        text = _ANSI_CSI_RE.sub("", text)
        text = _ANSI_TWO_RE.sub("", text)
    text = _STRIP_CTRL_RE.sub("", text)
    if not is_ascii and not text.isascii():
        text = "".join(ch for ch in text if ord(ch) < 0xA0 or unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATS)
    return text


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse ``[[REDACTED]]`` / ``[[[REDACTED]]]`` to ``[REDACTED]`` in O(N)."""
    if "[[REDACTED" not in text and "REDACTED]]" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("REDACTED", pos)
        if idx < 0:
            out.append(text[pos:])
            break
        left = idx
        while left > pos and text[left - 1] == "[":
            left -= 1
        right = idx + 8
        while right < n and text[right] == "]":
            right += 1
        if left < idx and right > idx + 8:
            out.append(text[pos:left])
            out.append(_REDACTED)
            pos = right
        else:
            out.append(text[pos : idx + 8])
            pos = idx + 8
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _PEM_BEGIN_RE.finditer(text):
        if m.start() < pos:
            continue
        out.append(text[pos : m.start()])
        next_begin = text.find("-----BEGIN ", m.end())
        search_end = next_begin if next_begin >= 0 else n
        end_m = _PEM_END_RE.search(text, m.end(), search_end)
        if end_m is not None:
            out.append(_REDACTED)
            pos = end_m.end()
        else:
            # Truncated PEM block without END marker: consume base64/header lines.
            cur = m.end()
            while cur < search_end:
                nl = text.find("\n", cur, search_end)
                line_end = search_end if nl < 0 else nl
                line = text[cur:line_end]
                if cur == m.end() and not line:
                    cur = line_end + 1 if nl >= 0 else search_end
                    continue
                if not line.strip() or not _PEM_BODY_LINE_RE.match(line):
                    break
                cur = line_end + 1 if nl >= 0 else search_end
            out.append(_REDACTED)
            pos = cur
    out.append(text[pos:])
    return "".join(out)


def _redact_putty_ppk(text: str) -> str:
    if (
        "PuTTY-User-Key-File-" not in text
        and "Private-Lines:" not in text
        and "Private-MAC:" not in text
        and "Private-Hash:" not in text
    ):
        return text
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        if line.startswith("PuTTY-User-Key-File-") or line.startswith(
            ("Private-Lines:", "Private-MAC:", "Private-Hash:")
        ):
            out.append(_REDACTED)
            i += 1
            while i < total:
                nxt = lines[i]
                if _PPK_HEADER_RE.match(nxt) or _PPK_B64_LINE_RE.match(nxt.strip()):
                    i += 1
                    continue
                break
        else:
            out.append(line)
            i += 1
    return "\n".join(out)


def _find_json_str_end(text: str, start: int, *, escaped_quote: bool) -> int:
    """Monotonically scan to the closing quote of a raw or JSON-escaped string."""
    n = len(text)
    i = start
    if not escaped_quote:
        while i < n:
            ch = text[i]
            if ch == "\\":
                i += 2
                continue
            if ch == '"' or ch == "\n":
                return i
            i += 1
        return n
    # JSON-escaped string delimited by \" (odd run of backslashes before ")
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i
        if ch == '"':
            bs = 0
            k = i - 1
            while k >= start and text[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 1:
                return i - 1
        i += 1
    return n


def _redact_quoted_headers(text: str) -> str:
    """Redact quoted CLI `-H "Header: val"` / `--header '...'` and JSON-escaped headers in O(N)."""
    if ":" not in text:
        return text
    # 1. CLI -H "..." / --header '...'
    if "-H" in text or "--header" in text:
        out: list[str] = []
        pos = 0
        n = len(text)
        for m in _QUOTED_CLI_HEADER_RE.finditer(text):
            if m.start() < pos:
                continue
            if m.start() > 0 and text[m.start() - 1] in _IDENT_CHAR_SET:
                continue
            quote = m.group(1)
            val_start = m.end()
            i = val_start
            while i < n:
                ch = text[i]
                if quote == '"' and ch == "\\":
                    i += 2
                    continue
                if ch == quote or ch == "\n":
                    break
                i += 1
            inner = text[val_start:i]
            colon = inner.find(":")
            if 0 < colon <= 48:
                hdr_norm = _HDR_NAME_NORM_WS_RE.sub(" ", inner[:colon].strip()).lower()
                if hdr_norm in _HTTP_SECRET_HEADERS:
                    out.append(text[pos:val_start])
                    out.append(inner[: colon + 1] + " " + _REDACTED)
                    pos = i
        out.append(text[pos:])
        text = "".join(out)

    # 2. JSON-escaped header lines like \"Authorization: Bearer tok\\r\\nHost: ok\" (O(N))
    if '\\"' in text or "\\r" in text or "\\n" in text:
        out2: list[str] = []
        pos2 = 0
        n2 = len(text)
        for m in _MIDLINE_HDR_RE.finditer(text):
            hdr_start = m.start()
            if hdr_start < pos2:
                continue
            colon = m.end() - 1
            if text[colon : colon + 3] == "://":
                continue
            prefix = text[max(0, hdr_start - 2) : hdr_start]
            if prefix not in ('\\"', "\\n"):
                continue
            val_start = m.end()
            while val_start < n2 and text[val_start] in (" ", "\t"):
                val_start += 1
            i = val_start
            while i < n2:
                if text[i] == "\n":
                    break
                if text[i] == "\\" and i + 1 < n2 and text[i + 1] in ("r", "n", '"'):
                    break
                i += 1
            out2.append(text[pos2:val_start])
            out2.append(_REDACTED)
            pos2 = i
        out2.append(text[pos2:])
        text = "".join(out2)
    return text


def _redact_json_secrets(text: str) -> str:
    """O(N) redactor for raw `"key": "val"` and JSON-escaped `\\"key\\": \\"val\\"`."""
    if ":" not in text or ('"' not in text and "'" not in text):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _JSON_KEY_COLON_RE.finditer(text):
        if m.start() < pos:
            continue
        q_pos = m.start()
        quote = text[q_pos]
        bs = 0
        k = q_pos - 1
        while k >= 0 and text[k] == "\\":
            bs += 1
            k -= 1
        escaped = quote == '"' and (bs % 2 == 1)
        search_floor = max(pos, q_pos - 44)
        key_end = q_pos - (1 if escaped else 0)
        key_start = -1
        j = key_end - 1
        while j >= search_floor:
            if text[j] == quote:
                if escaped:
                    if j > 0 and text[j - 1] == "\\":
                        key_start = j + 1
                        break
                else:
                    key_start = j + 1
                    break
            j -= 1
        if key_start < 0:
            continue
        raw_key = text[key_start:key_end]
        norm_key = _HDR_NAME_NORM_WS_RE.sub(" ", raw_key.strip()).lower()
        if norm_key not in _JSON_SECRET_KEYS:
            continue

        val_pos = m.end()
        while val_pos < n and text[val_pos] in (" ", "\t"):
            val_pos += 1
        if val_pos >= n:
            continue
        if escaped and text.startswith('\\"', val_pos):
            val_inner = val_pos + 2
            val_end = _find_json_str_end(text, val_inner, escaped_quote=True)
            out.append(text[pos:val_inner])
            out.append(_REDACTED)
            pos = val_end
        elif not escaped and text[val_pos] == quote:
            val_inner = val_pos + 1
            if quote == '"':
                val_end = _find_json_str_end(text, val_inner, escaped_quote=False)
            else:
                val_end = val_inner
                while val_end < n and text[val_end] not in ("'", "\n"):
                    val_end += 1
            out.append(text[pos:val_inner])
            out.append(_REDACTED)
            pos = val_end
        elif text[val_pos].isdigit():
            val_end = val_pos
            while val_end < n and (text[val_end].isdigit() or text[val_end] in ".+-eE"):
                val_end += 1
            out.append(text[pos:val_pos])
            out.append('"' + _REDACTED + '"' if not escaped else '\\"' + _REDACTED + '\\"')
            pos = val_end
    out.append(text[pos:])
    return "".join(out)


def _redact_midline_headers(line: str) -> str:
    """O(N) redactor for mid-line sensitive HTTP headers."""
    if ":" not in line:
        return line
    out: list[str] = []
    pos = 0
    n = len(line)
    for m in _MIDLINE_HDR_RE.finditer(line):
        hdr_start = m.start()
        if hdr_start < pos:
            continue
        colon = m.end() - 1
        if line[colon : colon + 3] == "://":
            continue
        prefix = line[max(0, hdr_start - 2) : hdr_start]
        is_esc_nl = prefix == "\\n"
        if not is_esc_nl and hdr_start > 0 and line[hdr_start - 1] in _IDENT_CHAR_SET:
            continue
        val_start = m.end()
        while val_start < n and line[val_start] in (" ", "\t"):
            val_start += 1
        if prefix in ('\\"', "\\n"):
            i = val_start
            while i < n:
                if line[i] == "\\" and i + 1 < n and line[i + 1] in ("r", "n", '"'):
                    break
                i += 1
            out.append(line[pos:val_start])
            out.append(_REDACTED)
            pos = i
            continue
        open_q = line[hdr_start - 1] if hdr_start > 0 and line[hdr_start - 1] in ('"', "'") else ""
        if open_q:
            i = val_start
            while i < n:
                if open_q == '"' and line[i] == "\\":
                    i += 2
                    continue
                if line[i] == open_q:
                    break
                i += 1
            out.append(line[pos:val_start])
            out.append(_REDACTED)
            pos = i
        else:
            out.append(line[pos:val_start])
            out.append(_REDACTED)
            pos = n
            break
    if not out:
        return line
    out.append(line[pos:])
    return "".join(out)


def _redact_header_and_yaml_lines(text: str) -> str:
    """Single O(N) line pass for HTTP headers (incl. obs-fold) and YAML secrets/block scalars."""
    if ":" not in text:
        return text
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        colon = line.find(":")
        if colon < 0:
            out.append(line)
            i += 1
            continue
        is_http_hdr = False
        is_yaml_key = False
        is_quoted_key = False
        indent_len = 0
        if colon <= 80 and line[colon : colon + 3] != "://":
            prefix = line[:colon]
            stripped_left = prefix.lstrip(" \t")
            indent_len = len(prefix) - len(stripped_left)
            key_part = stripped_left
            if key_part.startswith("- "):
                key_part = key_part[2:].lstrip(" \t")
            is_quoted_key = len(key_part) >= 2 and key_part[0] in ('"', "'") and key_part[-1] == key_part[0]
            unquoted_key = key_part[1:-1] if is_quoted_key else key_part
            norm_key = _HDR_NAME_NORM_WS_RE.sub(" ", unquoted_key.strip()).lower()
            is_http_hdr = norm_key in _HTTP_SECRET_HEADERS
            is_yaml_key = norm_key in _YAML_SECRET_KEYS

        rest = line[colon + 1 :]
        # Per YAML 1.2, YAML-only mapping keys require whitespace or EOL after ':';
        # avoids colliding with bare `secret:pass@host` userinfo.
        if is_yaml_key and not is_http_hdr and rest and rest[0] not in (" ", "\t"):
            is_yaml_key = False

        if not (is_http_hdr or is_yaml_key):
            if line.find(":", colon + 1) >= 0:
                out.append(_redact_midline_headers(line))
            else:
                out.append(line)
            i += 1
            continue

        rest_stripped = rest.strip()

        # Already redacted JSON line (e.g. `  "api_token": "[REDACTED]",`).
        if is_quoted_key and rest_stripped in ('"[REDACTED]"', '"[REDACTED]",', "'[REDACTED]'", "'[REDACTED]',"):
            out.append(line)
            i += 1
            continue

        # YAML block scalar (|, |-, |+, >, >-, >+, |2, etc.) — check BEFORE HTTP obs-fold!
        if _YAML_BLOCK_SCALAR_RE.match(rest_stripped):
            out.append(line[: colon + 1] + " " + _REDACTED)
            i += 1
            last_nonblank = i - 1
            j = i
            while j < total:
                nxt = lines[j]
                if not nxt.strip():
                    j += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                if nxt_indent > indent_len:
                    last_nonblank = j
                    j += 1
                    continue
                break
            i = last_nonblank + 1
            continue

        # Empty value: could be a parent YAML mapping or a folded plain scalar on next line.
        if not rest_stripped:
            if i + 1 < total:
                nxt = lines[i + 1]
                nxt_stripped = nxt.strip()
                nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                if (
                    nxt_stripped
                    and nxt_indent > indent_len
                    and ":" not in nxt_stripped
                    and not nxt_stripped.startswith("- ")
                ):
                    out.append(line[: colon + 1] + " " + _REDACTED)
                    i += 2
                    while i < total:
                        cont = lines[i]
                        cont_s = cont.strip()
                        cont_indent = len(cont) - len(cont.lstrip(" \t"))
                        if cont_s and cont_indent > indent_len and ":" not in cont_s and not cont_s.startswith("- "):
                            i += 1
                            continue
                        break
                    continue
            out.append(line)
            i += 1
            continue

        # Inline flow dict (e.g. `credentials: {"token": "[REDACTED]"}`): let JSON pass own it.
        if rest_stripped.startswith("{"):
            out.append(line)
            i += 1
            continue

        # Standard HTTP header or YAML scalar value on this line.
        out.append(line[: colon + 1] + " " + _REDACTED)
        i += 1
        # RFC 7230 obs-fold continuation lines for HTTP headers.
        if is_http_hdr:
            while i < total:
                nxt = lines[i]
                if not nxt or nxt[0] not in (" ", "\t"):
                    break
                nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                if indent_len == 0:
                    if not nxt.strip():
                        break
                    i += 1
                    continue
                nxt_s = nxt.strip()
                if nxt_s and nxt_indent > indent_len and ":" not in nxt_s:
                    i += 1
                    continue
                break
    return "\n".join(out)


def _extract_cmd_head(segment: str) -> str:
    """Return lowercased command basename for *segment*, skipping env/sudo/timeout wrappers."""
    skip_next = False
    for m in _CLI_WORD_RE.finditer(segment):
        tok = m.group(0)
        if tok.startswith(('"', "'")) and len(tok) >= 2 and tok[-1] == tok[0]:
            tok = tok[1:-1]
        if skip_next:
            skip_next = False
            continue
        if _CLI_ENV_ASSIGN_RE.match(tok):
            continue
        if tok.startswith("-"):
            continue
        base = os.path.basename(tok).lower()
        if base in _CLI_WRAPPER_CMDS:
            if base == "timeout":
                skip_next = True
            continue
        return base
    return ""


def _replace_cli_val(val: str) -> str:
    if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
        return val[0] + _REDACTED + val[0]
    return _REDACTED


def _redact_cli_segment(segment: str) -> str:
    if "-" not in segment:
        return segment
    cmd_head = _extract_cmd_head(segment)
    if cmd_head in _CLI_CRED_U_CMDS:
        if '"' not in segment and "'" not in segment:
            return _CLI_FLAG_ALL_UNQUOTED_RE.sub(r"\1\2\3" + _REDACTED, segment)

        def _sub_cred(m: re.Match[str]) -> str:
            s = m.start()
            if s > 0 and segment[s - 1] in _IDENT_CHAR_SET:
                return m.group(0)
            flag, eq, eqval, sp, spval, _att = m.groups()
            if sp is not None:
                if len(spval) >= 2 and spval[0] in ('"', "'") and spval[-1] == spval[0]:
                    return flag + sp + spval[0] + _REDACTED + spval[0]
                return flag + sp + _REDACTED
            if eq is not None:
                if len(eqval) >= 2 and eqval[0] in ('"', "'") and eqval[-1] == eqval[0]:
                    return flag + "=" + eqval[0] + _REDACTED + eqval[0]
                return flag + "=" + _REDACTED
            return flag + _REDACTED

        return _CLI_FLAG_ALL_RE.sub(_sub_cred, segment)

    if cmd_head in _CLI_NON_CRED_USER_CMDS:

        def _sub_always(m: re.Match[str]) -> str:
            s = m.start()
            if s > 0 and segment[s - 1] in _IDENT_CHAR_SET:
                return m.group(0)
            flag, eq, eqval, sp, spval = m.groups()
            if eq is not None:
                return flag + "=" + _replace_cli_val(eqval)
            return flag + sp + _replace_cli_val(spval)

        return _CLI_FLAG_ONLY_ALWAYS_RE.sub(_sub_always, segment)

    is_non_cred_u = cmd_head.startswith(_CLI_NON_CRED_U_PREFIXES)
    pattern = _CLI_FLAG_NO_SHORT_U_RE if is_non_cred_u else _CLI_FLAG_ALL_RE

    def _sub_generic(m: re.Match[str]) -> str:
        s = m.start()
        if s > 0 and segment[s - 1] in _IDENT_CHAR_SET:
            return m.group(0)
        groups = m.groups()
        flag, eq, eqval, sp, spval = groups[:5]
        fl = flag.lower()
        if eq is not None:
            if fl == "--user" and eqval.isascii() and eqval.isdigit():
                return m.group(0)
            return flag + "=" + _replace_cli_val(eqval)
        if sp is not None:
            if fl == "--user" and spval.isascii() and spval.isdigit():
                return m.group(0)
            if fl in ("-u", "-U") and ":" not in spval:
                return m.group(0)
            return flag + sp + _replace_cli_val(spval)
        att = groups[5]
        if fl in ("-u", "-U") and ":" not in att:
            return m.group(0)
        return flag + _REDACTED

    return pattern.sub(_sub_generic, segment)


def _redact_cli_flags(text: str) -> str:
    """Monotonic O(N) CLI flag redaction with per-command command-head tracking."""
    if "-" not in text:
        return text
    out: list[str] = []
    seg_start = 0
    for m in _CLI_QUOTE_OR_SEP_RE.finditer(text):
        tok = m.group(0)
        if tok[0] in ('"', "'"):
            continue
        out.append(_redact_cli_segment(text[seg_start : m.start()]))
        out.append(tok)
        seg_start = m.end()
    out.append(_redact_cli_segment(text[seg_start:]))
    return "".join(out)


def _is_numeric_port(text: str) -> bool:
    return bool(text) and len(text) <= 5 and text.isascii() and text.isdigit() and 1 <= int(text) <= 65535


def _is_smuggled_secret_tail(tok: str) -> bool:
    """Return True iff *tok* looks like a smuggled secret token after ``[REDACTED]``, not benign prose/URL/flag."""
    if not tok:
        return False
    if tok == _REDACTED:
        return True
    if "://" in tok or tok.startswith(("-", "HTTP/", "http/")):
        return False
    low = tok.lower()
    if low.startswith(("mailto:", "http:", "https:", "ssh:", "ftp:", "ws:", "wss:")):
        return False
    if tok.endswith(":"):
        return False
    if "=" in tok:
        eq = tok.find("=")
        if 0 < eq < len(tok) - 1:
            left = tok[:eq]
            right = tok[eq + 1 :]
            if right.strip("=") and left.replace("_", "").replace("-", "").replace(".", "").isalnum():
                return False
    core = tok.rstrip(".,;:!?)]}\"'")
    if not core:
        return False
    if core == _REDACTED:
        return True
    if core.isascii() and core.isdigit():
        return len(core) >= 6
    if core.isascii() and core.isalpha():
        if core.islower():
            return False
        if core[0].isupper() and core[1:].islower():
            return False
        if any(c.islower() for c in core) and any(c.isupper() for c in core):
            return True
        return len(core) >= 16
    has_alpha = any(c.isalpha() for c in core)
    has_digit = any(c.isdigit() for c in core)
    if has_alpha and has_digit:
        return True
    if has_alpha:
        if any(c in core for c in ("_", "+", "/", "=", "$", "~", "%", "@")):
            if core.startswith(("/", "./", "../")):
                return False
            return True
        if any(c.isupper() for c in core) and any(c.islower() for c in core):
            return True
    return False


def _consume_smuggled_tail(text: str, pos: int, stop_chars: frozenset[str]) -> int:
    """Monotonically consume whitespace-separated smuggled secret tokens after ``[REDACTED]``."""
    n = len(text)
    cur = pos
    while cur < n:
        ws = cur
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws == cur or ws >= n or ws - cur > 8:
            break
        if text.startswith(_REDACTED, ws):
            tok_end = ws + len(_REDACTED)
            while tok_end < n and text[tok_end] != "@":
                if text.startswith(_REDACTED, tok_end):
                    tok_end += len(_REDACTED)
                elif text[tok_end] in stop_chars:
                    break
                else:
                    tok_end += 1
            cur = tok_end
            continue
        tok_end = ws
        while tok_end < n:
            if text.startswith(_REDACTED, tok_end):
                tok_end += len(_REDACTED)
            elif text[tok_end] in stop_chars:
                break
            else:
                tok_end += 1
        if tok_end == ws:
            break
        tok = text[ws:tok_end]
        if tok.endswith("=") and tok_end < n and text[tok_end] in ("[", "{", "(", '"', "'"):
            break
        if not _is_smuggled_secret_tail(tok):
            break
        cur = tok_end
    return cur


def _find_last_at_marker(s: str) -> tuple[int, str]:
    i0 = s.rfind("@")
    i1 = s.rfind("%40")
    i2 = s.rfind("%2540")
    best = i0
    tok = "@"
    if i1 > best:
        best = i1
        tok = "%40"
    if i2 > best:
        best = i2
        tok = "%2540"
    return best, tok


def _extract_host_seg(after_at: str, pct_mode: int) -> str:
    seg = after_at.split("/", 1)[0]
    if "\\" in seg:
        seg = seg.split("\\", 1)[0]
    if pct_mode >= 1 and "%" in seg:
        low = seg.lower()
        cut = len(seg)
        for needle in ("%2f", "%252f", "%3f", "%253f", "%23", "%2523", "%26", "%2526"):
            idx = low.find(needle)
            if 0 <= idx < cut:
                cut = idx
        seg = seg[:cut]
    return seg


def _host_looks_domain(host_seg: str) -> bool:
    if not host_seg:
        return False
    if "." in host_seg or host_seg.lower() == "localhost" or host_seg.startswith("["):
        return True
    if ":" in host_seg and _is_numeric_port(host_seg.rsplit(":", 1)[1]):
        return True
    return False


def _strip_leading_slashes(mid: str, pct_mode: int) -> tuple[str, bool]:
    i = 0
    n = len(mid)
    while i < n:
        if mid[i] == "/":
            i += 1
        elif mid[i : i + 2] == "\\/":
            i += 2
        elif pct_mode >= 2 and mid[i : i + 5].lower() == "%252f":
            i += 5
        elif pct_mode >= 1 and mid[i : i + 3].lower() == "%2f":
            i += 3
        else:
            break
    body = mid[i:]
    has_extra = "/" in body or "\\/" in body
    if not has_extra and pct_mode >= 1 and "%" in body:
        low = body.lower()
        has_extra = "%2f" in low or (pct_mode >= 2 and "%252f" in low)
    return body, has_extra


def _is_suspicious_slash_auth(auth: str, mid: str, after_at: str, *, is_file: bool, pct_mode: int = 0) -> bool:
    auth_up = auth.upper()
    if auth_up in (_REDACTED, "%5BREDACTED%5D", "%255BREDACTED%255D"):
        return True
    if auth.endswith(("@", "%40", "%2540")):
        return True
    if "@" in auth or "%40" in auth or "%2540" in auth:
        return False
    if not auth:
        return not is_file
    host_seg = _extract_host_seg(after_at, pct_mode)
    is_dom = _host_looks_domain(host_seg)
    _mid_body, has_extra_slash = _strip_leading_slashes(mid, pct_mode)
    if ":" in auth and not (auth.startswith("[") and auth.endswith("]")):
        left, _, right = auth.rpartition(":")
        if not _is_numeric_port(right):
            return True
        if left and "." not in left and left.lower() != "localhost" and not left.startswith("["):
            return is_dom and not has_extra_slash
        return False
    if pct_mode >= 1 and "%" in auth:
        low = auth.lower()
        c_idx = low.rfind("%253a") if pct_mode >= 2 else -1
        c_len = 5
        c1 = low.rfind("%3a")
        if c1 > c_idx:
            c_idx = c1
            c_len = 3
        if c_idx >= 0:
            left = auth[:c_idx]
            right = auth[c_idx + c_len :]
            if not _is_numeric_port(right):
                return True
            if left and "." not in left and left.lower() != "localhost" and not left.startswith("["):
                return is_dom and not has_extra_slash
            return False
    if "." not in auth and auth.lower() != "localhost" and not auth.startswith("["):
        return is_dom and not has_extra_slash
    return False


def _scheme_is_file(text: str, marker_start: int) -> bool:
    s = marker_start
    floor = max(0, marker_start - 16)
    while s > floor and (text[s - 1].isalnum() or text[s - 1] in "+.-"):
        s -= 1
    return text[s:marker_start].lower() == "file"


def _redact_raw_uri_smuggling(text: str) -> str:
    """Strictly O(N) monotonic scanner for raw `://` slash-smuggling and space-smuggling."""
    n = len(text)
    out: list[str] = []
    pos = 0
    scan = 0
    chunk_end = 0
    next_scheme = 0
    while scan < n:
        idx = text.find("://", scan)
        if idx < 0:
            break
        if idx < pos:
            scan = pos
            continue
        if idx == 0 or not (text[idx - 1].isalnum() or text[idx - 1] in "+.-"):
            scan = idx + 3
            continue
        auth_start = idx + 3
        dm = _RAW_AUTH_DELIM_RE.search(text, auth_start)
        auth_end = dm.start() if dm is not None else n
        # Space-smuggling: `https://[REDACTED] <S>@example.com/a` or `https://user:[REDACTED] <S>@example.com/a`
        if auth_end < n and text[auth_end] in (" ", "\t") and text[auth_start:auth_end].endswith(_REDACTED):
            ws = auth_end
            while ws < n and text[ws] in (" ", "\t"):
                ws += 1
            if ws - auth_end <= 8 and ws < n:
                dm_sp = _RAW_AUTH_DELIM_RE.search(text, ws)
                tok_e = dm_sp.start() if dm_sp is not None else n
                at_sp = text.rfind("@", ws, tok_e)
                if at_sp > ws:
                    out.append(text[pos:auth_start])
                    out.append(_REDACTED)
                    pos = at_sp
                    scan = at_sp + 1
                    continue
        if auth_end < n and text[auth_end] == "/":
            auth = text[auth_start:auth_end]
            if ("@" in auth and not auth.endswith("@")) or (
                auth and ":" not in auth and "@" not in auth and "." in auth
            ):
                scan = auth_end + 1
                continue
            if auth_end >= chunk_end:
                um = _RAW_URL_END_RE.search(text, auth_end)
                chunk_end = um.start() if um is not None else n
            if next_scheme <= auth_end:
                next_scheme = text.find("://", auth_end)
            bound = chunk_end if (next_scheme < 0 or next_scheme > chunk_end) else next_scheme
            tail_at = text.rfind("@", auth_end, bound)
            if tail_at >= 0:
                if _is_suspicious_slash_auth(
                    auth,
                    text[auth_end:tail_at],
                    text[tail_at + 1 : bound],
                    is_file=_scheme_is_file(text, idx),
                    pct_mode=0,
                ):
                    out.append(text[pos:auth_start])
                    out.append(_REDACTED)
                    pos = tail_at
                    scan = tail_at + 1
                    continue
        scan = auth_end + 1 if auth_end > idx + 3 else idx + 3
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_uri_userinfo(text: str) -> str:
    """Monotonic O(N) URI userinfo redactor for raw, backslash-escaped, 1x/2x pct-encoded, and =// URIs."""
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    has_raw = "://" in text
    has_esc = ":\\/" in text
    has_pct = "%" in text
    has_eq_dbl = "=//" in text
    if not (has_raw or has_esc or has_pct or has_eq_dbl):
        return text

    # Fast C-level pass for standard raw scheme://...@ plus strictly O(N) raw slash/space smuggling.
    if has_raw and "@" in text:
        text = _RAW_URI_AT_RE.sub("://" + _REDACTED + "@", text)
        text = _redact_raw_uri_smuggling(text)

    # Full monotonic pass only needed for escaped, pct-encoded, or protocol-relative `=//` URIs.
    if not (has_esc or has_pct or has_eq_dbl):
        return text

    markers = list(_URI_MARKER_RE.finditer(text))
    if not markers:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    chunk_end = 0
    next_m_idx = 0
    num_markers = len(markers)
    for m_idx, m in enumerate(markers):
        if m.start() < pos:
            continue
        marker = m.group(0)
        is_eq = marker.startswith("=")
        if not is_eq:
            if m.start() == 0 or not (text[m.start() - 1].isalnum() or text[m.start() - 1] in "+.-"):
                continue
        auth_start = m.end()
        if marker in ("://", "=//"):
            pct_mode = 0
            dm = _RAW_AUTH_DELIM_RE.search(text, auth_start)
            auth_end = dm.start() if dm is not None else n
            # Space-smuggling: `=//[REDACTED] <S>@example.com` or `https://user:[REDACTED] <S>%40example.com`
            if auth_end < n and text[auth_end] in (" ", "\t") and text[auth_start:auth_end].endswith(_REDACTED):
                ws = auth_end
                while ws < n and text[ws] in (" ", "\t"):
                    ws += 1
                if ws - auth_end <= 8 and ws < n:
                    dm_sp = _RAW_AUTH_DELIM_RE.search(text, ws)
                    tok_e = dm_sp.start() if dm_sp is not None else n
                    at_sp, _ = _find_last_at_marker(text[ws:tok_e])
                    if at_sp > 0:
                        out.append(text[pos:auth_start])
                        out.append(_REDACTED)
                        pos = ws + at_sp
                        continue
            has_slash = auth_end < n and text[auth_end] == "/"
        elif marker == ":\\/\\/":
            pct_mode = 0
            dm = _ESC_AUTH_DELIM_RE.search(text, auth_start)
            auth_end = dm.start() if dm is not None else n
            has_slash = auth_end < n and (text[auth_end] == "/" or text[auth_end : auth_end + 2] == "\\/")
        elif marker.startswith("%3") or marker.startswith("=%2"):
            pct_mode = 1
            dm = _ENC1_AUTH_DELIM_RE.search(text, auth_start)
            auth_end = dm.start() if dm is not None else n
            has_slash = auth_end < n and (text[auth_end] == "/" or text[auth_end : auth_end + 3].upper() == "%2F")
        else:
            pct_mode = 2
            dm = _ENC2_AUTH_DELIM_RE.search(text, auth_start)
            auth_end = dm.start() if dm is not None else n
            has_slash = auth_end < n and (
                text[auth_end] == "/"
                or text[auth_end : auth_end + 3].upper() == "%2F"
                or text[auth_end : auth_end + 5].upper() == "%252F"
            )

        auth = text[auth_start:auth_end]
        best, _ = _find_last_at_marker(auth)
        if has_slash and (best < 0 or auth.endswith(("@", "%40", "%2540"))):
            if auth_end >= chunk_end:
                um = _RAW_URL_END_RE.search(text, auth_end)
                chunk_end = um.start() if um is not None else n
            if next_m_idx <= m_idx:
                next_m_idx = m_idx + 1
            while next_m_idx < num_markers and markers[next_m_idx].start() < auth_end:
                next_m_idx += 1
            next_start = markers[next_m_idx].start() if next_m_idx < num_markers else n
            bound = chunk_end if next_start > chunk_end else next_start
            tail_at, tail_tok = _find_last_at_marker(text[auth_end:bound])
            if tail_at >= 0:
                is_file = False if is_eq else _scheme_is_file(text, m.start())
                if _is_suspicious_slash_auth(
                    auth,
                    text[auth_end : auth_end + tail_at],
                    text[auth_end + tail_at + len(tail_tok) : bound],
                    is_file=is_file,
                    pct_mode=pct_mode,
                ):
                    out.append(text[pos:auth_start])
                    out.append(_REDACTED)
                    pos = auth_end + tail_at
                    continue
        if best >= 0:
            out.append(text[pos:auth_start])
            out.append(_REDACTED)
            pos = auth_start + best
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_bare_userinfo(text: str) -> str:
    """Redact bare `user:pass@host` and bare slash/at-slash smuggling while preserving benign emails and paths."""
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text

    def _sub_tok(m: re.Match[str]) -> str:
        tok = m.group(0)
        if ("@" not in tok and "%40" not in tok and "%2540" not in tok) or _URI_MARKER_RE.search(tok) is not None:
            return tok
        prefix = ""
        body = tok
        eq_idx = body.find("=")
        first_at = body.find("@")
        if first_at < 0:
            first_at = body.find("%40")
        if first_at < 0:
            first_at = body.find("%2540")
        if 0 < eq_idx < first_at and body[:eq_idx].replace("_", "").replace("-", "").isalnum():
            prefix = body[: eq_idx + 1]
            body = body[eq_idx + 1 :]
        slash_idx = body.find("/")
        head = body if slash_idx < 0 else body[:slash_idx]
        tail = "" if slash_idx < 0 else body[slash_idx:]

        if tail:
            tail_at, tail_tok = _find_last_at_marker(tail)
            if tail_at >= 0:
                after_at = tail[tail_at + len(tail_tok) :]
                host_seg = after_at.split("/", 1)[0]
                if host_seg and _HOST_START_RE.match(host_seg):
                    mid = tail[:tail_at]
                    suspicious = False
                    if head == _REDACTED or head.endswith(("@", "%40", "%2540")):
                        suspicious = True
                    elif "@" not in head and "%40" not in head and "%2540" not in head:
                        if ":" in head or "%3a" in head.lower():
                            if ":" in head:
                                left, _, right = head.partition(":")
                                right_last = head.rsplit(":", 1)[1]
                            else:
                                c_pos = head.lower().find("%3a")
                                left = head[:c_pos]
                                right = head[c_pos + 3 :]
                                right_last = right
                            is_benign_scheme = (
                                left.lower() in _BENIGN_COLON_SCHEMES
                                and ":" not in right
                                and "%3a" not in right.lower()
                            )
                            is_host_port = (
                                "." in left or left.lower() == "localhost" or left.startswith("[")
                            ) and _is_numeric_port(right_last)
                            if not is_benign_scheme and not is_host_port:
                                suspicious = True
                        elif (
                            head
                            and "." not in head
                            and head.lower() != "localhost"
                            and not head.startswith("[")
                            and mid.lstrip("/") == ""
                            and _host_looks_domain(host_seg)
                        ):
                            suspicious = True
                    if suspicious:
                        return prefix + _REDACTED + tail_tok + after_at

        last_at, at_tok = _find_last_at_marker(head)
        if last_at <= 0:
            return tok
        userinfo = head[:last_at]
        host = head[last_at + len(at_tok) :]
        if not host or not _HOST_START_RE.match(host):
            return tok
        has_colon = ":" in userinfo
        has_pct_colon = "%3a" in userinfo.lower() or "%253a" in userinfo.lower()
        has_extra_at = "@" in userinfo or "%40" in userinfo or "%2540" in userinfo
        if not (has_colon or has_pct_colon or has_extra_at):
            return tok
        if has_colon and not has_extra_at:
            left, _, right = userinfo.partition(":")
            if left.lower() in _BENIGN_COLON_SCHEMES and ":" not in right and "%3a" not in right.lower():
                return tok
        return prefix + _REDACTED + at_tok + host + tail

    return _BARE_AT_TOKEN_RE.sub(_sub_tok, text)


def _redact_dbl_slash_redacted_tail(text: str) -> str:
    """Monotonic O(N) redactor for ``// [REDACTED] <smuggled>`` and ``//[REDACTED] <smuggled>``."""
    if "//" not in text or _REDACTED not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    scan = 0
    while scan < n:
        idx = text.find("//", scan)
        if idx < 0:
            break
        if idx < pos:
            scan = pos
            continue
        r_start = idx + 2
        while r_start < n and text[r_start] in (" ", "\t") and r_start - (idx + 2) < 8:
            r_start += 1
        if text.startswith(_REDACTED, r_start):
            red_end = r_start + len(_REDACTED)
            if red_end >= n or text[red_end] in ("@", "/"):
                scan = red_end + 1
                continue
            end = red_end
            # Check for glued smuggled secret (e.g. `//[REDACTED]<S>`, preserving `@host`, `%40host`, and `/path`).
            g_end = end
            while g_end < n and text[g_end] not in _SMUG_SLASH_STOP_CHARS and text[g_end] not in ("@", "/"):
                if text[g_end : g_end + 3] == "%40" or text[g_end : g_end + 5] == "%2540":
                    break
                g_end += 1
            if g_end > end and _is_smuggled_secret_tail(text[end:g_end]):
                end = g_end
            if end < n and text[end] in (" ", "\t"):
                end = _consume_smuggled_tail(text, end, _SMUG_SLASH_STOP_CHARS)
            if end > red_end:
                out.append(text[pos:red_end])
                pos = end
                scan = end
                continue
            scan = red_end
            continue
        scan = idx + 2
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_digest_auth(text: str) -> str:
    """Monotonic O(N) redactor for standalone HTTP ``Digest`` auth parameter lists and smuggled tails."""
    if "=" not in text and _REDACTED not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    scan_floor = 0
    for m in _DIGEST_AUTH_RE.finditer(text):
        s = m.start()
        if s < pos or s < scan_floor:
            continue
        if s > 0 and text[s - 1] in _IDENT_CHAR_SET:
            continue
        cur = m.end()
        if cur >= n:
            continue
        scheme = text[s : s + 6]
        if text.startswith(_REDACTED, cur):
            end = cur + len(_REDACTED)
            while end < n:
                if text.startswith(_REDACTED, end):
                    end += len(_REDACTED)
                elif text[end] in _AUTH_TOKEN_CHARS:
                    end += 1
                else:
                    break
            end = _consume_smuggled_tail(text, end, _SMUG_AUTH_STOP_CHARS)
            if end > cur + len(_REDACTED):
                out.append(text[pos:s])
                out.append(scheme + " " + _REDACTED)
                pos = end
            scan_floor = end
            continue
        # Parse comma- or space-separated `key=val` auth-params monotonically.
        p = cur
        last_pair_end = cur
        has_digest_param = False
        while p < n:
            k_start = p
            if not text[p].isalpha():
                break
            while p < n and (text[p].isalnum() or text[p] in ("_", "-", "*")) and p - k_start < 32:
                p += 1
            key = text[k_start:p].lower()
            while p < n and text[p] in (" ", "\t") and p - k_start < 40:
                p += 1
            if p >= n or text[p] != "=":
                break
            p += 1
            while p < n and text[p] in (" ", "\t"):
                p += 1
            if p >= n:
                break
            if text[p] == '"':
                p += 1
                while p < n:
                    if text[p] == "\\":
                        p += 2
                        continue
                    if text[p] == '"' or text[p] == "\n":
                        break
                    p += 1
                if p < n and text[p] == '"':
                    p += 1
            elif text[p] == "'":
                p += 1
                while p < n and text[p] not in ("'", "\n"):
                    p += 1
                if p < n and text[p] == "'":
                    p += 1
            else:
                v_start = p
                while p < n and text[p] not in (" ", "\t", "\n", "\r", ",", ";", ")", "]", "}"):
                    p += 1
                if p == v_start:
                    break
            if key in _DIGEST_AUTH_PARAMS:
                has_digest_param = True
            last_pair_end = p
            ws = p
            while ws < n and text[ws] in (" ", "\t"):
                ws += 1
            if ws < n and text[ws] == ",":
                p = ws + 1
                while p < n and text[p] in (" ", "\t"):
                    p += 1
                continue
            if ws > p and ws < n and text[ws].isalpha():
                nk = ws
                while nk < n and (text[nk].isalnum() or text[nk] in ("_", "-", "*")) and nk - ws < 32:
                    nk += 1
                if text[ws:nk].lower() in _DIGEST_AUTH_PARAMS:
                    nw = nk
                    while nw < n and text[nw] in (" ", "\t") and nw - ws < 40:
                        nw += 1
                    if nw < n and text[nw] == "=":
                        p = ws
                        continue
            break
        if has_digest_param and last_pair_end > cur:
            out.append(text[pos:s])
            out.append(scheme + " " + _REDACTED)
            pos = last_pair_end
        if last_pair_end > scan_floor:
            scan_floor = last_pair_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_auth_schemes(text: str) -> str:
    """Monotonic O(N) redactor for standalone auth schemes and no-colon API key headers."""
    if " " not in text and "\t" not in text:
        return text
    text = _redact_digest_auth(text)
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _AUTH_SCHEME_RE.finditer(text):
        s = m.start()
        if s < pos:
            continue
        if s > 0 and text[s - 1] in _IDENT_CHAR_SET:
            continue
        end = m.end()
        while end < n:
            if text.startswith(_REDACTED, end):
                end += len(_REDACTED)
            elif text[end] in _AUTH_TOKEN_CHARS:
                end += 1
            else:
                break
        end = _consume_smuggled_tail(text, end, _SMUG_AUTH_STOP_CHARS)
        out.append(text[pos:s])
        out.append(m.group(1) + " " + _REDACTED)
        pos = end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _consume_pct_smuggled_tail(text: str, pos: int, stop_re: re.Pattern[str], *, double_enc: bool) -> int:
    """Monotonically consume `%20`/`%2520`-separated smuggled secret tokens in pct-encoded params."""
    n = len(text)
    cur = pos
    while cur < n:
        if double_enc and text[cur : cur + 5] == "%2520":
            tok_s = cur + 5
        elif text[cur : cur + 3] == "%20":
            tok_s = cur + 3
        else:
            break
        if tok_s >= n:
            break
        sm = stop_re.search(text, tok_s)
        tok_e = sm.start() if sm is not None else n
        if tok_e <= tok_s:
            break
        tok = text[tok_s:tok_e]
        tok_up = tok.upper()
        if tok_up in (_REDACTED, "%5BREDACTED%5D", "%255BREDACTED%255D") or _is_smuggled_secret_tail(tok):
            cur = tok_e
            continue
        break
    return cur


def _redact_params(text: str) -> str:
    """O(N) redactor for raw, matrix, fragment, bare, and 1x/2x pct-encoded sensitive params."""
    if "=" not in text and "%" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _PARAM_CAND_RE.finditer(text):
        eq_start = m.start("sep")
        if eq_start < pos:
            continue
        pre = m.group("pre")
        raw_name = m.group("key")
        is_matrix = pre == ";"
        if pre == "%":
            upper = raw_name.upper()
            if len(raw_name) >= 7 and upper.startswith("25") and upper[2:4] in _PCT_DELIM_2:
                is_matrix = upper[2:4] == "3B"
                raw_name = raw_name[4:]
            elif len(raw_name) >= 5 and upper[:2] in _PCT_DELIM_2:
                is_matrix = upper[:2] == "3B"
                raw_name = raw_name[2:]
        name = raw_name.lower()
        if name not in _SENSITIVE_PARAM_SET:
            continue
        sep = m.group("sep")
        val_start = m.end()
        if val_start >= n:
            continue
        if sep == "=":
            ch = text[val_start]
            if ch in ('"', "'"):
                i = val_start + 1
                while i < n:
                    if ch == '"' and text[i] == "\\":
                        i += 2
                        continue
                    if text[i] == ch or text[i] == "\n":
                        break
                    i += 1
                if i < n and text[i] == ch:
                    out.append(text[pos : val_start + 1])
                    out.append(_REDACTED)
                    pos = i
                    continue
                stop_m = _PARAM_RAW_STOP_RE.search(text, val_start + 1)
                val_end = stop_m.start() if stop_m is not None else n
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = val_end
                continue
            if name in ("authorization", "proxy_authorization", "proxy-authorization"):
                am = _PARAM_AUTH_PREFIX_RE.match(text, val_start)
                if am is not None:
                    a_end = _consume_smuggled_tail(text, am.end(), _SMUG_PARAM_STOP_CHARS)
                    out.append(text[pos:val_start])
                    out.append(_REDACTED)
                    pos = a_end
                    continue
            stop_re = _PARAM_MATRIX_STOP_RE if (is_matrix or name == "jsessionid") else _PARAM_RAW_STOP_RE
            stop_m = stop_re.search(text, val_start)
            val_end = stop_m.start() if stop_m is not None else n
            if val_end > val_start:
                if text[val_start:val_end] == "//":
                    ws = val_end
                    while ws < n and text[ws] in (" ", "\t"):
                        ws += 1
                    if ws > val_end and ws - val_end <= 8 and text.startswith(_REDACTED, ws):
                        val_end = ws + len(_REDACTED)
                        while val_end < n:
                            if text.startswith(_REDACTED, val_end):
                                val_end += len(_REDACTED)
                            elif text[val_end] in _SMUG_PARAM_STOP_CHARS:
                                break
                            else:
                                val_end += 1
                val_end = _consume_smuggled_tail(text, val_end, _SMUG_PARAM_STOP_CHARS)
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = val_end
        elif len(sep) == 3:
            stop_m = _PARAM_ENC1_STOP_RE.search(text, val_start)
            val_end = stop_m.start() if stop_m is not None else n
            if val_end > val_start:
                val_end = _consume_pct_smuggled_tail(text, val_end, _PARAM_ENC1_STOP_RE, double_enc=False)
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = val_end
        else:
            stop_m = _PARAM_ENC2_STOP_RE.search(text, val_start)
            val_end = stop_m.start() if stop_m is not None else n
            if val_end > val_start:
                val_end = _consume_pct_smuggled_tail(text, val_end, _PARAM_ENC2_STOP_RE, double_enc=True)
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = val_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_der_and_tokens(text: str) -> str:
    n = len(text)

    def _sub_plain(m: re.Match[str]) -> str:
        tok = m.group(0)
        s = m.start()
        e = m.end()
        prev = text[s - 1] if s > 0 else ""
        nxt = text[e] if e < n else ""
        if tok.startswith(_DER_PREFIXES):
            return tok if prev in _DER_LEFT_BLOCK_SET else _REDACTED
        if tok.startswith(("gh", "gl")):
            return tok if prev in _WORD_CHAR_SET else _REDACTED
        if tok.startswith(_AWS_PREFIXES):
            return tok if (prev in _ALNUM_CHAR_SET or nxt in _ALNUM_CHAR_SET) else _REDACTED
        return tok if prev in _IDENT_CHAR_SET else _REDACTED

    text = _PLAIN_TOKENS_RE.sub(_sub_plain, text)
    if "." not in text:
        return text

    n2 = len(text)

    def _sub_dot(m: re.Match[str]) -> str:
        tok = m.group(0)
        s = m.start()
        e = m.end()
        if tok.startswith("https://"):
            return _REDACTED
        prev = text[s - 1] if s > 0 else ""
        nxt = text[e] if e < n2 else ""
        if tok.startswith(("ya29.", "hvs.", "hvb.")):
            return tok if prev in _IDENT_CHAR_SET else _REDACTED
        if tok[0] in ("M", "N", "O"):
            return tok if (prev in _IDENT_DOT_CHAR_SET or nxt in _IDENT_CHAR_SET) else _REDACTED
        return tok if prev in _IDENT_DOT_CHAR_SET else _REDACTED

    return _DOT_TOKENS_RE.sub(_sub_dot, text)


def _sanitize_diagnostic(text: object, *, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """O(N) idempotent diagnostic sanitizer; always sanitizes BEFORE truncation."""
    if text is None:
        return ""
    s = text if type(text) is str else str(text)
    if not s:
        return ""
    s = _strip_ansi_and_controls(s)
    s = _collapse_redacted_brackets(s)
    s = _redact_pem_blocks(s)
    s = _redact_putty_ppk(s)
    s = _redact_quoted_headers(s)
    s = _redact_json_secrets(s)
    s = _redact_header_and_yaml_lines(s)
    s = _redact_cli_flags(s)
    s = _redact_uri_userinfo(s)
    s = _redact_bare_userinfo(s)
    s = _redact_dbl_slash_redacted_tail(s)
    s = _redact_auth_schemes(s)
    s = _redact_params(s)
    s = _redact_der_and_tokens(s)
    s = _collapse_redacted_brackets(s)
    if max_len is not None and len(s) > max_len:
        keep = max(0, max_len - len(_TRUNC_SUFFIX))
        s = s[:keep] + _TRUNC_SUFFIX
    return s


def _sanitize_json_strings(data: dict[str, Any]) -> dict[str, Any]:
    """Iteratively sanitize untrusted dict keys and string values inside a parsed fleet result dict.

    Clean keys retain their exact names regardless of insertion order; any key
    modified by sanitization that collides with a clean key or an earlier
    sanitized key is disambiguated deterministically with an idempotent prefix.
    """
    root: dict[str, Any] = {}
    stack: list[tuple[Any, Any]] = [(data, root)]
    while stack:
        src, dst = stack.pop()
        if type(src) is dict:
            entries = [(k, _sanitize_diagnostic(k), v) for k, v in src.items()]
            exact_clean = {sk for k, sk, _v in entries if type(k) is str and k == sk}
            next_idx: dict[str, int] = {}
            for k, sk, v in entries:
                if type(k) is str and k == sk:
                    target_k = sk
                elif sk not in exact_clean and sk not in dst:
                    target_k = sk
                else:
                    idx = next_idx.get(sk, 2)
                    while True:
                        cand = "(%d) %s" % (idx, sk) if sk else "(%d)" % idx
                        idx += 1
                        if cand not in exact_clean and cand not in dst:
                            target_k = cand
                            next_idx[sk] = idx
                            break
                if type(v) is str:
                    dst[target_k] = _sanitize_diagnostic(v)
                elif type(v) is dict:
                    child_d: dict[str, Any] = {}
                    dst[target_k] = child_d
                    stack.append((v, child_d))
                elif type(v) is list:
                    child_l: list[Any] = [None] * len(v)
                    dst[target_k] = child_l
                    stack.append((v, child_l))
                else:
                    dst[target_k] = v
        elif type(src) is list:
            for idx, item in enumerate(src):
                if type(item) is str:
                    dst[idx] = _sanitize_diagnostic(item)
                elif type(item) is dict:
                    child_d2: dict[str, Any] = {}
                    dst[idx] = child_d2
                    stack.append((item, child_d2))
                elif type(item) is list:
                    child_l2: list[Any] = [None] * len(item)
                    dst[idx] = child_l2
                    stack.append((item, child_l2))
                else:
                    dst[idx] = item
    return root


# --- Shizuku module operations ---


def shizuku_installed(run_command, device, pkg=SHIZUKU_PKG):
    device = _validate_device(device)
    pkg = _validate_package(pkg)
    rc, out, _err = adb_shell(run_command, device, "pm path %s" % shlex.quote(pkg))
    if type(rc) is not int or rc != 0 or type(out) is not str:
        return False
    return "package:" in normalize_adb_output(out)


# Set by any status or start reply carrying the marker; main() resets it.
_auth = {"unanswered": False}


def shizuku_status(run_command, device):
    """The HEADLESS_STATUS reply, or "" when adb failed."""
    device = _validate_device(device)
    rc, out, _err = adb_shell(
        run_command,
        device,
        "am broadcast -a %s -n %s 2>/dev/null" % (shlex.quote(HEADLESS_STATUS), shlex.quote(HEADLESS_RECEIVER)),
    )
    text = normalize_adb_output(out) if type(rc) is int and rc == 0 and type(out) is str else ""
    if status_auth_unanswered(text):
        _auth["unanswered"] = True
    return text


def shizuku_state(run_command, device, status=None):
    device = _validate_device(device)
    if status is None:
        text = shizuku_status(run_command, device)
    else:
        if type(status) is not str:
            raise ValueError("status must be a str")
        text = status
    if "result=1" in text:
        return "up"
    rc, out, _err = adb_shell(run_command, device, "pgrep -f '[s]hizuku_(plus_)?server' >/dev/null && echo up")
    if type(rc) is int and rc == 0 and type(out) is str and "up" in normalize_adb_output(out):
        return "up"
    return "starting" if "result=0" in text else "down"


def shizuku_running(run_command, device):
    return shizuku_state(run_command, device) == "up"


def wait_while_starting(run_command, device, timeout, state="starting"):
    device = _validate_device(device)
    bound = _validate_timeout(timeout, "timeout", allow_float=True, minimum=0, maximum=MAX_START_TIMEOUT)
    if type(state) is not str:
        raise ValueError("state must be a str")
    remaining = float(bound)
    while state == "starting" and remaining > 0.0:
        step = 1.0 if remaining >= 1.0 else remaining
        time.sleep(1 if step == 1.0 else step)
        remaining -= step
        state = shizuku_state(run_command, device)
    return state


def port5555_open(run_command, device):
    device = _validate_device(device)
    rc, out, _err = adb_shell(run_command, device, "grep -q ':15B3' /proc/net/tcp && echo open || echo closed")
    return type(rc) is int and rc == 0 and type(out) is str and "open" in normalize_adb_output(out)


def send_headless_start(run_command, device):
    """Plain HEADLESS_START, never ``--ez force true``: "sent", "withheld" or "failed"."""
    device = _validate_device(device)
    # Since API 26 an implicit broadcast to a manifest receiver is dropped.
    rc, out, _err = adb_shell(
        run_command,
        device,
        "am broadcast -a %s -n %s" % (shlex.quote(HEADLESS_START), shlex.quote(HEADLESS_RECEIVER)),
    )
    out_text = normalize_adb_output(out) if type(out) is str else ""
    if start_withheld(out_text):
        _auth["unanswered"] = True
        return START_WITHHELD
    return "sent" if type(rc) is int and rc == 0 else "failed"


def server_staleness(run_command, device, pkg=SHIZUKU_PKG):
    """parse_staleness() of the on-device probe; all unknown if adb fails."""
    device = _validate_device(device)
    pkg = _validate_package(pkg)
    rc, out, _err = adb_shell(run_command, device, staleness_probe(pkg))
    return parse_staleness(normalize_adb_output(out) if type(rc) is int and rc == 0 and type(out) is str else "")


def staleness_fields(staleness):
    return dict(
        server_stale=staleness["stale"],
        server_started=staleness["server_start"],
        package_updated=staleness["package_updated"],
    )


def wait_stopped(run_command, device, timeout):
    device = _validate_device(device)
    bound = _validate_timeout(timeout, "timeout", allow_float=True, minimum=0, maximum=MAX_START_TIMEOUT)
    deadline = time.monotonic() + bound
    while shizuku_running(run_command, device):
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)
    return True


def stop_server(run_command, device, timeout=None):
    """HEADLESS_STOP, then SIGTERM if the server outlives it. True once it is gone.

    The receiver only stops a server the manager believes is running and
    answers NOT_RUNNING otherwise; the server runs as uid shell, so the adb
    shell can end it directly in that case.
    """
    device = _validate_device(device)
    raw_timeout = STOP_TIMEOUT if timeout is None else timeout
    bound = _validate_timeout(raw_timeout, "timeout", allow_float=True, minimum=0, maximum=MAX_START_TIMEOUT)
    adb_shell(
        run_command,
        device,
        "am broadcast -a %s -n %s" % (shlex.quote(HEADLESS_STOP), shlex.quote(HEADLESS_RECEIVER)),
    )
    if wait_stopped(run_command, device, bound):
        return True
    adb_shell(run_command, device, "pkill -f '[s]hizuku_(plus_)?server'")
    return wait_stopped(run_command, device, bound)


def push_fleet_profile(module, device, profile):
    device = _validate_device(device)
    content = _serialize_fleet_profile(profile)
    tmpdir = _validate_tmpdir(module.tmpdir)
    push_timeout = _validate_timeout(
        DEFAULT_SLOW_TIMEOUT, "push_timeout", allow_float=True, minimum=1, maximum=MAX_START_TIMEOUT
    )
    tmp_path = _write_temp_fleet_profile(tmpdir, content)
    try:
        rc, _out, err = run_command_with_timeout(
            module.run_command,
            ["adb", "-s", device, "push", tmp_path, FLEET_PROFILE_PATH],
            timeout=push_timeout,
            get_bin_path_fn=module.get_bin_path,
        )
        if type(rc) is not int or rc != 0:
            err_text = normalize_adb_output(err if type(err) is str else "")
            return False, "push fleet profile failed: %s" % _sanitize_diagnostic(err_text)
    finally:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
    rc, _out, err = adb_shell(module.run_command, device, "chmod 644 %s" % shlex.quote(FLEET_PROFILE_PATH))
    if type(rc) is not int or rc != 0:
        return False, "chmod fleet profile failed"
    rc, _out, err = adb_shell(
        module.run_command,
        device,
        "mkdir -p %s && cp %s %s"
        % (shlex.quote(FLEET_APPLY_DIR), shlex.quote(FLEET_PROFILE_PATH), shlex.quote(FLEET_APPLY_PATH)),
    )
    if type(rc) is not int or rc != 0:
        err_text = normalize_adb_output(err if type(err) is str else "")
        return False, "copy fleet profile into the app's files dir failed: %s" % _sanitize_diagnostic(err_text)
    return True, "ok"


def apply_fleet_profile(run_command, device):
    device = _validate_device(device)
    rc, _out, _err = adb_shell(
        run_command,
        device,
        # --ez: the activity reads `silent` as a boolean; a string extra reads
        # as false and the result toast pops up on the phone.
        "am start --user 0 -a %s -e profile_path %s --ez silent true -n %s"
        % (shlex.quote(APPLY_FLEET), shlex.quote(FLEET_APPLY_PATH), shlex.quote(FLEET_ACTIVITY)),
    )
    return type(rc) is int and rc == 0


def device_epoch(run_command, device):
    device = _validate_device(device)
    rc, out, _err = adb_shell(run_command, device, "date +%s")
    if type(rc) is not int or rc != 0 or type(out) is not str:
        return None
    text = normalize_adb_output(out)
    if not text or len(text) > MAX_EPOCH_DIGITS or not (text.isascii() and text.isdigit()):
        return None
    return int(text)


def read_fleet_result(run_command, device):
    """The app's last apply record as a dict, or None if absent/unparseable."""
    device = _validate_device(device)
    rc, out, _err = adb_shell(run_command, device, "cat %s 2>/dev/null" % shlex.quote(FLEET_RESULT_PATH))
    if type(rc) is not int or rc != 0 or type(out) is not str:
        return None
    try:
        data = _loads_strict_json(normalize_adb_output(out))
    except ValueError:
        return None
    if type(data) is not dict:
        return None
    ts = data.get("ts")
    if type(ts) is not int or ts < 0 or ts > MAX_EPOCH_VALUE:
        return None
    return _sanitize_json_strings(data)


def fleet_result_baseline(run_command, device):
    """The earliest ``ts`` that can belong to an apply started now.

    Taken from the phone's own clock, so Mac/phone skew cannot make a fresh
    result look stale. Inclusive because ``ts`` is whole seconds. Without a
    readable clock, anything newer than the record already there will do.
    """
    device = _validate_device(device)
    now = device_epoch(run_command, device)
    if now is not None:
        return now
    prior = read_fleet_result(run_command, device)
    return prior["ts"] + 1 if prior else 0


def wait_fleet_result(run_command, device, since, timeout=None):
    """Poll for a result with ``ts >= since``; FLEET_RESULT_UNREPORTED if none."""
    device = _validate_device(device)
    since = _validate_since(since)
    raw_timeout = FLEET_RESULT_TIMEOUT if timeout is None else timeout
    bound = _validate_timeout(raw_timeout, "timeout", allow_float=True, minimum=0, maximum=MAX_START_TIMEOUT)
    deadline = time.monotonic() + bound
    while True:
        result = read_fleet_result(run_command, device)
        if result is not None and result["ts"] >= since:
            return result
        if time.monotonic() >= deadline:
            return FLEET_RESULT_UNREPORTED
        time.sleep(1)


def fleet_result_failed(result):
    # Only an explicit false fails: "unreported" is an older app build.
    return type(result) is dict and result.get("success") is False


def reconcile_fleet_profile(module, device, profile):
    """Push + apply the fleet profile regardless of whether Shizuku was just
    started or was already running.

    ``watchdog`` (and the rest of the fleet profile) is only ever set by this
    profile, and the app itself defaults ``watchdog`` to off. Only applying
    the profile on a cold start means a device that has drifted out of the
    desired configuration (fresh install predating the profile, an app
    update that reset SharedPreferences, a partial first provisioning run)
    never gets reconciled as long as Shizuku happens to stay up — silently
    disarming the binder-death auto-restart chain the profile is meant to
    arm. See stayturgid#34.

    Returns ``(reconciled, result)``: ``result`` is the app's apply record
    (see read_fleet_result) or FLEET_RESULT_UNREPORTED.
    """
    device = _validate_device(device)
    ok, msg = push_fleet_profile(module, device, profile)
    if not ok:
        module.warn("fleet profile reconciliation: %s" % _sanitize_diagnostic(msg))
        return False, FLEET_RESULT_UNREPORTED
    since = fleet_result_baseline(module.run_command, device)
    if not apply_fleet_profile(module.run_command, device):
        module.warn("fleet profile reconciliation: apply_fleet_profile failed")
        return False, FLEET_RESULT_UNREPORTED
    result = wait_fleet_result(module.run_command, device, since)
    if result == FLEET_RESULT_UNREPORTED:
        module.warn(
            "fleet profile apply sent but the app reported no result in %ds "
            "(app build predates %s?)" % (FLEET_RESULT_TIMEOUT, FLEET_RESULT_PATH)
        )
    return not fleet_result_failed(result), result


def report(module, device, **result):
    """exit_json with ``auth_unanswered``; warns (or fails, when asked) while it is set."""
    device = _validate_device(device)
    result["auth_unanswered"] = _auth["unanswered"]
    if _auth["unanswered"]:
        module.warn("%s: %s" % (device, SHIZUKU_START_WITHHELD_MSG))
        if module.params.get("fail_on_auth_unanswered") is True:
            module.fail_json(msg="%s: %s" % (device, SHIZUKU_START_WITHHELD_MSG), **result)
    module.exit_json(**result)


def finish(module, device, fleet_result, **result):
    """report(), or fail_json when the app recorded a failed apply."""
    device = _validate_device(device)
    result["fleet_profile_result"] = fleet_result
    if fleet_result_failed(fleet_result):
        raw_msg = fleet_result.get("message")
        safe_msg = _sanitize_diagnostic(raw_msg) if type(raw_msg) is str else _sanitize_diagnostic(str(raw_msg))
        module.fail_json(
            msg="fleet profile apply failed on the device: %s" % safe_msg,
            auth_unanswered=_auth["unanswered"],
            **result,
        )
    report(module, device, **result)


def main():
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            shizuku_pkg=dict(type="str", default=SHIZUKU_PKG),
            connect=dict(type="bool", default=True),
            fleet_profile=dict(type="dict"),
            start_timeout=dict(type="int", default=15),
            fail_on_auth_unanswered=dict(type="bool", default=False),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        pkg = _validate_package(module.params["shizuku_pkg"])
        do_connect = _validate_bool(module.params["connect"], "connect")
        _validate_bool(module.params["fail_on_auth_unanswered"], "fail_on_auth_unanswered")
        start_timeout = int(
            _validate_timeout(
                module.params["start_timeout"],
                "start_timeout",
                allow_float=False,
                minimum=0,
                maximum=MAX_START_TIMEOUT,
            )
        )
        raw_profile = module.params["fleet_profile"]
        if raw_profile is None or (type(raw_profile) is dict and not raw_profile):
            profile = DEFAULT_FLEET_PROFILE
        else:
            profile = _validate_fleet_profile(raw_profile)
    except ValueError as exc:
        module.fail_json(msg=_sanitize_diagnostic(str(exc)))
        return

    _auth["unanswered"] = False

    if do_connect and not module.check_mode:
        adb_connect(module.run_command, device)

    if module.check_mode:
        state = shizuku_state(module.run_command, device)
        running = state == "up"
        if running:
            staleness = server_staleness(module.run_command, device, pkg)
            if staleness["stale"] == STALE_YES:
                report(
                    module,
                    device,
                    changed=True,
                    shizuku="already_up",
                    start_method="would_restart_stale",
                    port5555="unknown",
                    **staleness_fields(staleness),
                )
            report(
                module,
                device,
                changed=False,
                shizuku="already_up",
                start_method="already_up",
                port5555="unknown",
                **staleness_fields(staleness),
            )
        if state == "starting":
            report(
                module,
                device,
                changed=False,
                shizuku="starting",
                start_method="already_starting",
                port5555="unknown",
            )
        report(module, device, changed=True, shizuku="down", start_method="would_start", port5555="unknown")

    if not shizuku_installed(module.run_command, device, pkg):
        module.fail_json(msg="Shizuku (%s) is not installed on %s" % (pkg, device))

    state = shizuku_state(module.run_command, device)
    if state == "starting":
        state = wait_while_starting(module.run_command, device, start_timeout, state)
        if state == "starting":
            module.fail_json(
                msg="Shizuku is still STARTING; not sending another start while authorisation may be pending",
                auth_unanswered=_auth["unanswered"],
            )
    running = state == "up"
    staleness = server_staleness(module.run_command, device, pkg) if running else parse_staleness("")
    stale = staleness_fields(staleness)
    restarted_stale = False
    if running and staleness["stale"] == STALE_YES:
        # Stopped here, started again by the cold-start path below, which
        # already knows how to fall back to a native launch.
        if not stop_server(module.run_command, device):
            module.fail_json(
                msg="Shizuku server (started %s) is older than its package (updated %s, epoch seconds) "
                "and did not stop (HEADLESS_STOP, then SIGTERM)"
                % (staleness["server_start"], staleness["package_updated"]),
                auth_unanswered=_auth["unanswered"],
                **stale,
            )
        running = False
        restarted_stale = True
    port_open = port5555_open(module.run_command, device) if running else False

    if running and port_open:
        reconciled, fleet_result = reconcile_fleet_profile(module, device, profile)
        finish(
            module,
            device,
            fleet_result,
            changed=False,
            shizuku="already_up",
            start_method="already_up",
            port5555="open",
            fleet_profile_reconciled=reconciled,
            **stale,
        )

    if running and not port_open:
        reconciled, fleet_result = reconcile_fleet_profile(module, device, profile)
        finish(
            module,
            device,
            fleet_result,
            changed=False,
            shizuku="up_no_port",
            start_method="already_up",
            port5555="closed",
            fleet_profile_reconciled=reconciled,
            **stale,
        )

    start_method = "none"

    # A withheld HEADLESS_START is never retried: the native launch below runs
    # from this already-authorised adb shell and offers Shizuku's key to nobody.
    state = "down"
    if not _auth["unanswered"] and send_headless_start(module.run_command, device) != START_WITHHELD:
        time.sleep(3)
        state = wait_while_starting(
            module.run_command, device, start_timeout, shizuku_state(module.run_command, device)
        )
    if state == "up":
        start_method = "headless"
    elif state == "starting":
        module.fail_json(
            msg="Shizuku is still STARTING; not falling back while authorisation may be pending",
            auth_unanswered=_auth["unanswered"],
            **stale,
        )
    else:
        apk = resolve_apk(module.run_command, device, pkg)
        if apk is not None:
            try:
                safe_apk = _validate_apk_path(apk)
            except ValueError as exc:
                module.fail_json(
                    msg=_sanitize_diagnostic(str(exc)),
                    auth_unanswered=_auth["unanswered"],
                    **stale,
                )
                return
            rc, _out, _err = start_native(module.run_command, device, safe_apk, pkg)
            time.sleep(2)
            if shizuku_running(module.run_command, device):
                start_method = "native"
            else:
                module.fail_json(
                    msg="Shizuku failed to start via both HEADLESS_START and native launch",
                    auth_unanswered=_auth["unanswered"],
                    **stale,
                )
    if restarted_stale:
        start_method = "restarted_stale"

    reconciled, fleet_result = reconcile_fleet_profile(module, device, profile)
    time.sleep(1)
    if not _auth["unanswered"]:
        send_headless_start(module.run_command, device)

    deadline = time.monotonic() + start_timeout
    while time.monotonic() < deadline:
        if shizuku_running(module.run_command, device) and port5555_open(module.run_command, device):
            break
        time.sleep(1)

    final_running = shizuku_running(module.run_command, device)
    final_port = "open" if port5555_open(module.run_command, device) else "closed"

    if final_running and final_port == "open":
        finish(
            module,
            device,
            fleet_result,
            changed=True,
            shizuku="up",
            start_method=start_method,
            port5555=final_port,
            fleet_profile_reconciled=reconciled,
            **stale,
        )
    elif final_running:
        module.warn("Shizuku is running but port 5555 is closed — fleet profile may need a second apply")
        finish(
            module,
            device,
            fleet_result,
            changed=True,
            shizuku="up_no_port",
            start_method=start_method,
            port5555="closed",
            fleet_profile_reconciled=reconciled,
            **stale,
        )
    else:
        module.fail_json(
            msg="Shizuku failed to come up within %ds timeout" % start_timeout,
            fleet_profile_result=fleet_result,
            start_method=start_method,
            auth_unanswered=_auth["unanswered"],
            **stale,
        )


if __name__ == "__main__":
    main()
