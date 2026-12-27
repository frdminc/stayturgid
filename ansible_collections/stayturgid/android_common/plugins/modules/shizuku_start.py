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
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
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

_FORBIDDEN_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_DEVICE_STANDARD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}\Z")
_DEVICE_MDNS_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?: [A-Za-z0-9._-]+)*(?: \([1-9][0-9]*\))?\._adb-tls-(?:connect|pairing)\._tcp\.?\Z"
)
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
    if _DEVICE_MDNS_RE.match(device):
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
        raise ValueError("tmpdir is not accessible: %s" % exc) from exc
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


# --- Diagnostic sanitizer (delegated to stayturgid.android_common.diag_redact) ---


def _sanitize_diagnostic(
    text: object,
    *,
    max_len: int | None = MAX_DIAGNOSTIC_LEN,
    single_line: bool = True,
) -> str:
    """Delegate untrusted diagnostic sanitization to shared ``diag_redact``."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=single_line)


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
    try:
        rc, out, _err = adb_shell(run_command, device, "date +%s")
    except ValueError:
        return None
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
        safe_msg = _sanitize_diagnostic(raw_msg)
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
