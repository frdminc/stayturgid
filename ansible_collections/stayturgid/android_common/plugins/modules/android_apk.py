#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_apk
short_description: Install an APK on a device via adb with failure parsing
description:
  - Installs an APK from a local path, a URL, or a GitHub release
    (C(gh release download)) with C(adb install -r).
  - Parses C(INSTALL_FAILED_*) / C(Failure) output — adb can exit 0 while the
    install actually failed.
  - Idempotent by package presence; set C(force=true) to reinstall, or
    C(version_name) to upgrade only when the installed version differs.
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  package:
    description: Package id used for the idempotence check.
    type: str
    required: true
  apk_path:
    description: Local APK file to install.
    type: path
  url:
    description: Download URL for the APK (fetched to a temp file).
    type: str
  gh_repo:
    description: GitHub C(owner/repo) to download a release asset from (needs C(gh) CLI).
    type: str
  gh_pattern:
    description: Asset glob for C(gh release download --pattern).
    type: str
  gh_tag:
    description: Release tag (default latest).
    type: str
  gh_latest:
    description:
      - Resolve the newest release of I(gh_repo) (prereleases such as a
        C(nightly) tag included) on every run and install its I(gh_pattern) asset.
      - The APK is verified against the SHA-256 digest GitHub publishes for that
        asset (C(assets[].digest)); an asset without a digest is installed
        unverified. Idempotent by comparing the digest with the installed
        C(base.apk). When GitHub cannot be reached the release last
        resolved (kept under C(~/.cache/stayturgid/apks/gh-latest)) is reused if its APK is
        still cached, an installed app is left alone, and only a first install with nothing
        cached fails; each case warns. Mutually exclusive with I(gh_tag), I(checksum) and
        I(version_name).
    type: bool
    default: false
  gh_tag_prefix:
    description:
      - Only with I(gh_latest). Consider only releases whose whole tag is this prefix
        followed by a plain integer, for example C(agent-r) matches C(agent-r101) but not
        C(agent-rz), C(agent-r1x), C(agent-r999.1), C(agent-ci-0.9.19) or C(agent-v0.9.19), and
        take the one with the highest number (not the first listed). Without it the newest release of
        any tag is used.
      - Also part of the key of the remembered release, so two entries of one repository
        with different prefixes never share a memory.
      - Fails when no release carries the prefix. Ignored unless I(gh_latest) is true.
    type: str
  gh_skip_prereleases:
    description:
      - Only with I(gh_latest). Skip releases GitHub marks as prereleases, so a beta tag
        published after the stable one is not installed.
      - Leave it off for an upstream whose only release channel is a republished
        prerelease (C(nightly)).
    type: bool
    default: false
  gh_latest_pin_to_cache:
    description:
      - Only with I(gh_latest). Skip GitHub entirely and install the release last
        resolved for I(gh_repo) and I(gh_pattern) (the one the rest of the fleet runs),
        read from C(~/.cache/stayturgid/apks/gh-latest) and its APK from the sha256
        cache. The cached APK is verified against the remembered digest.
      - Fails, never falling back to the newest release, when no release was remembered or
        its cached APK is missing or does not match.
      - Ignored unless I(gh_latest) is true.
    type: bool
    default: false
  version_name:
    description: Expected versionName; install only when the device differs.
    type: str
  checksum:
    description:
      - Expected SHA-256 digest of the APK before any optional resigning.
      - Accepts either the bare hexadecimal digest or C(sha256:<digest>).
    type: str
  force:
    description: Install even when the package is already present.
    type: bool
    default: false
  clean:
    description:
      - Uninstall the package before installing (only when an install is
        actually happening; the already-installed idempotency check still
        short-circuits first).
      - Forces the installer to re-extract native libs. Needed on Fire OS 8,
        which does not re-extract libs on an in-place C(adb install -r)
        upgrade, leaving native-lib-dependent components (e.g. shizuku_server
        loading librish.so) broken until a fresh install.
    type: bool
    default: false
  clean_on_incompatible:
    description:
      - If an in-place upgrade fails with an Android package or signature
        incompatibility, uninstall the stale package and retry once.
      - Never for a version downgrade (the device holds a newer build than the
        pin); that fails the install instead of losing the app's data.
      - This makes an immutable version lock convergent from packages installed
        through a different signing lineage. The fallback removes application
        data and runs only after the ordinary preserving upgrade has failed.
    type: bool
    default: true
  installer:
    description: Installer package to spoof (C(adb install -i), e.g. com.android.vending).
    type: str
  extra_args:
    description: Extra C(adb install) arguments.
    type: list
    elements: str
    default: []
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
  resign:
    description:
      - Resign the APK with a debug keystore before installing.
      - Required for unsigned fork builds (operator/Obtainium, operator/Shizuku, etc.).
    type: bool
    default: false
  apksigner_bin:
    description:
      - Path to C(apksigner) (Android SDK build-tools). Used by I(resign=true) and I(signer_sha256);
        C(aapt2) is taken from the same directory.
    type: path
  signer_sha256:
    description:
      - Hex SHA-256 of the one signing certificate the APK must carry, checked with
        C(apksigner verify --print-certs) before anything is installed or uninstalled. The package
        name in the APK (C(aapt2 dump badging)) must also equal I(package).
      - Pins the signer, not the version, so a C(gh_latest) release can roll while a release written by
        anyone without the key is refused. Fails closed when apksigner or aapt2 is missing.
      - Checked on a fresh install too, where Android has no earlier signer to compare with.
    type: str
  required_apk_entry:
    description:
      - Exact name of a nonempty file that must be present in the signed APK archive.
        Use to distinguish artifacts that share the same signing certificate and package.
      - Requires I(signer_sha256).
    type: str
  keystore:
    description: Debug keystore path. Ignored unless I(resign=true).
    type: path
  keystore_pass:
    description: Keystore password. Ignored unless I(resign=true).
    type: str
    default: android
  key_alias:
    description: Key alias in the keystore. Ignored unless I(resign=true).
    type: str
    default: androiddebugkey
  install_timeout:
    description: >-
      Seconds before C(adb install) is killed. Without this, a stuck install
      (e.g. an on-device confirmation dialog nobody is present to tap) hangs
      forever — this ansible-core's C(run_command) has no timeout of its own.
    type: int
    default: 180
  download_timeout:
    description: >-
      Seconds the one download may take. The deploy passes its own window
      (C(stayturgid_download_timeout_seconds), normally
      C(STAYTURGID_DEPLOY_TIMEOUT_SECONDS)). There is no second attempt and no
      fallback that deletes a partial and starts over. When the window expires,
      or the transfer fails, this module fails the deploy and names the file.
      A partial under C(~/.cache/stayturgid/apks/partials) is kept so the next
      deploy continues it.
    type: int
    default: 1800
  detached_install:
    description:
      - Install through a detached on-device script, for an APK that carries the
        adb transport itself (Tailscale over a C(host:5555) tailnet target).
        Replacing that app drops the adb connection mid-install, which a plain
        C(adb install -r) reports as a bare failure and which, with the Play
        Protect verifier switched off from the Mac, would leave it off.
      - The APK is pushed to C(/data/local/tmp/stayturgid-<package>.apk), then one
        C(adb shell) starts a C(nohup) script that disables the verifier settings,
        runs C(pm install -r --user), restores the verifier settings to their
        pre-install values, deletes the APK and writes the C(pm) output to
        C(/data/local/tmp/stayturgid-<package>.log). The module then reconnects
        and polls that log for up to I(detached_timeout) seconds.
      - Refused together with I(clean) and I(work_profile). The
        I(clean_on_incompatible) fallback is not run; it would need a second
        detached step, so an incompatible upgrade fails the install instead.
    type: bool
    default: false
  detached_timeout:
    description: >-
      Seconds to keep reconnecting and polling for the detached install's log
      before giving up. Ignored unless I(detached_install=true).
    type: int
    default: 300
"""

EXAMPLES = r"""
- name: Install a local APK
  stayturgid.android_common.android_apk:
    device: "{{ adb_target }}"
    package: com.example.app
    apk_path: /tmp/app.apk
  delegate_to: localhost

- name: Install latest Shizuku from a GitHub release
  stayturgid.android_common.android_apk:
    device: "{{ adb_target }}"
    package: moe.shizuku.privileged.api
    gh_repo: thedjchi/Shizuku
    gh_pattern: "*.apk"
  delegate_to: localhost

- name: Install fork build with resign
  stayturgid.android_common.android_apk:
    device: "{{ adb_target }}"
    package: moe.shizuku.privileged.api
    gh_repo: operator/Shizuku
    gh_pattern: "*universal*"
    resign: true
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: True when an install ran.
  type: bool
reason:
  description: Install outcome or skip reason.
  type: str
"""

import errno
import fcntl
import fnmatch
import hashlib
import importlib
import json
import os
import re
import shlex
import stat
import sys
import tempfile
import time
import urllib.parse
import zipfile

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.urls import fetch_url

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    adb_shell,
    normalize_adb_output,
    package_installed,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.apk_install import (
    parse_install_result,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    REDACTED as _REDACTED,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_MEMORY_JSON_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_INT_DIGITS = 64
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024
MAX_APK_HASH_BYTES = 2 * 1024 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 86400
_HASH_CHUNK_BYTES = 1024 * 1024
_LOCK_TIMEOUT_SECONDS = 30.0
_LOCK_POLL_SECONDS = 0.05
_LOCK_MAX_RETRIES = 16


_FORBIDDEN_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")

_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_SHA256_ANY_RE = re.compile(r"[0-9a-fA-F]{64}")
_DEVICE_RE = re.compile(r"[A-Za-z0-9._:\[\]-]+")
_PACKAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.]*")
_GH_REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:~-]*")
_USER_ID_RE = re.compile(r"(?:[0-9]{1,5}|current|all)")


def _has_forbidden_chars(value):
    return not isinstance(value, str) or bool(_FORBIDDEN_CHAR_RE.search(value))


def _sanitize_diagnostic(text, max_len=None):
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _reject_json_constant(token):
    raise ValueError("disallowed JSON constant: %s" % token)


def _reject_duplicate_json_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


def _parse_json_int(raw_int):
    digits = raw_int[1:] if raw_int.startswith("-") else raw_int
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds %d digits" % MAX_JSON_INT_DIGITS)
    return int(raw_int)


def _check_json_depth(text, max_depth):
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeds %d" % max_depth)
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("malformed JSON nesting")


def _check_no_surrogates(obj):
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            for ch in cur:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise ValueError("surrogate code point in JSON string")
        elif isinstance(cur, dict):
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def _safe_json_loads(raw, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH):
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeds maximum size")
        text = raw.decode("utf-8", errors="strict")
    elif isinstance(raw, str):
        if len(raw.encode("utf-8", errors="surrogatepass")) > max_bytes:
            raise ValueError("JSON payload exceeds maximum size")
        text = raw
    else:
        raise TypeError("JSON payload must be str or bytes")
    _check_json_depth(text, max_depth)
    parsed = json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_int=_parse_json_int,
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    _check_no_surrogates(parsed)
    return parsed


def _open_regular_read(path, require_private=False):
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("path is not a regular file")
        if require_private and st.st_nlink != 1:
            raise OSError("private file has unexpected hardlinks")
    except Exception:
        os.close(fd)
        raise
    return fd


def _is_regular_file(path, require_private=False):
    try:
        fd = _open_regular_read(path, require_private=require_private)
    except OSError:
        return False
    os.close(fd)
    return True


def _read_file_bounded(path, max_bytes, require_private=False):
    fd = _open_regular_read(path, require_private=require_private)
    chunks = []
    total = 0
    try:
        while total <= max_bytes:
            want = min(_HASH_CHUNK_BYTES, max_bytes + 1 - total)
            chunk = os.read(fd, want)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    if total > max_bytes:
        raise ValueError("file exceeds maximum allowed size")
    return b"".join(chunks)


def _ensure_private_dir(path):
    if os.path.islink(path):
        raise OSError("cache directory must not be a symlink")
    os.makedirs(path, mode=0o700, exist_ok=True)
    if os.path.islink(path) or not os.path.isdir(path):
        raise OSError("cache directory is not a valid directory")


def _atomic_write_bytes(path, data):
    parent = os.path.dirname(path) or "."
    _ensure_private_dir(parent)
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".tmp-")
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
        tmp_path = ""
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        if fd != -1:
            os.close(fd)
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _copy_file_atomic(src, dst, require_src_private=False, max_bytes=MAX_APK_HASH_BYTES):
    parent = os.path.dirname(dst) or "."
    _ensure_private_dir(parent)
    src_fd = _open_regular_read(src, require_private=require_src_private)
    dst_fd = -1
    tmp_path = ""
    total = 0
    try:
        dst_fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".tmp-")
        os.fchmod(dst_fd, 0o600)
        while total <= max_bytes:
            want = min(_HASH_CHUNK_BYTES, max_bytes + 1 - total)
            chunk = os.read(src_fd, want)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("file exceeds maximum allowed size")
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                written += os.write(dst_fd, view[written:])
        os.fsync(dst_fd)
        os.close(dst_fd)
        dst_fd = -1
        os.replace(tmp_path, dst)
        tmp_path = ""
    finally:
        os.close(src_fd)
        if dst_fd != -1:
            os.close(dst_fd)
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _has_traversal_segment(path):
    return ".." in path.replace("\\", "/").split("/")


def _is_safe_filename(name):
    return (
        isinstance(name, str)
        and bool(name)
        and not _has_forbidden_chars(name)
        and not name.startswith("-")
        and name not in (".", "..")
        and "/" not in name
        and "\\" not in name
        and os.path.basename(name) == name
    )


def _is_valid_http_url(url, allow_http=True):
    if not isinstance(url, str) or not url or _has_forbidden_chars(url):
        return False
    if any(ch.isspace() for ch in url):
        return False
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    allowed = ("https", "http") if allow_http else ("https",)
    return parts.scheme.lower() in allowed and bool(parts.netloc)


def _is_valid_tag(tag):
    return (
        isinstance(tag, str)
        and bool(tag)
        and not _has_forbidden_chars(tag)
        and not any(ch.isspace() for ch in tag)
        and not tag.startswith("-")
        and "\\" not in tag
        and "?" not in tag
        and "#" not in tag
        and not _has_traversal_segment(tag)
    )


def _validate_module_params(module):
    params = module.params
    device = params["device"]
    if _has_forbidden_chars(device) or device.startswith("-") or not _DEVICE_RE.fullmatch(device):
        module.fail_json(msg="invalid device identifier")
        return False

    package = params["package"]
    if _has_forbidden_chars(package) or ".." in package or not _PACKAGE_RE.fullmatch(package):
        module.fail_json(msg="invalid package identifier")
        return False

    for path_opt in ("apk_path", "apksigner_bin", "keystore"):
        val = params.get(path_opt)
        if val is not None:
            if not val or _has_forbidden_chars(val) or val.startswith("-") or _has_traversal_segment(val):
                module.fail_json(msg="invalid %s path" % path_opt)
                return False

    url = params.get("url")
    if url is not None and not _is_valid_http_url(url, allow_http=True):
        module.fail_json(msg="invalid url: only http/https URLs without control characters are allowed")
        return False

    gh_repo = params.get("gh_repo")
    if gh_repo is not None:
        if (
            _has_forbidden_chars(gh_repo)
            or not _GH_REPO_RE.fullmatch(gh_repo)
            or any(".." in part for part in gh_repo.split("/"))
        ):
            module.fail_json(msg="invalid gh_repo: expected owner/repo")
            return False

    gh_pattern = params.get("gh_pattern")
    if gh_pattern is not None:
        if (
            not gh_pattern
            or _has_forbidden_chars(gh_pattern)
            or gh_pattern.startswith("-")
            or "/" in gh_pattern
            or "\\" in gh_pattern
            or ".." in gh_pattern
        ):
            module.fail_json(msg="invalid gh_pattern")
            return False

    gh_tag = params.get("gh_tag")
    if gh_tag is not None and not _is_valid_tag(gh_tag):
        module.fail_json(msg="invalid gh_tag")
        return False

    gh_tag_prefix = params.get("gh_tag_prefix")
    if gh_tag_prefix is not None:
        if (
            not gh_tag_prefix
            or _has_forbidden_chars(gh_tag_prefix)
            or any(ch.isspace() for ch in gh_tag_prefix)
            or gh_tag_prefix.startswith("-")
            or "/" in gh_tag_prefix
            or "\\" in gh_tag_prefix
            or ".." in gh_tag_prefix
        ):
            module.fail_json(msg="invalid gh_tag_prefix")
            return False

    version_name = params.get("version_name")
    if version_name is not None:
        if _has_forbidden_chars(version_name) or not _VERSION_RE.fullmatch(version_name):
            module.fail_json(msg="invalid version_name")
            return False

    checksum = params.get("checksum")
    if checksum is not None:
        if _has_forbidden_chars(checksum) or not re.fullmatch(r"(?:sha256:)?[0-9a-fA-F]{64}", checksum.strip()):
            module.fail_json(msg="invalid checksum: expected 64-character hex SHA-256")
            return False

    signer = params.get("signer_sha256")
    if signer is not None:
        if _has_forbidden_chars(signer) or not _SHA256_ANY_RE.fullmatch(signer):
            module.fail_json(msg="signer_sha256 must be a 64-character hex SHA-256")
            return False

    installer = params.get("installer")
    if installer is not None:
        if _has_forbidden_chars(installer) or ".." in installer or not _PACKAGE_RE.fullmatch(installer):
            module.fail_json(msg="invalid installer package identifier")
            return False

    entry = params.get("required_apk_entry")
    if entry is not None:
        if (
            not entry
            or _has_forbidden_chars(entry)
            or entry.startswith("/")
            or entry.startswith("-")
            or "\\" in entry
            or _has_traversal_segment(entry)
        ):
            module.fail_json(msg="invalid required_apk_entry")
            return False

    extra_args = params.get("extra_args")
    if not isinstance(extra_args, list):
        module.fail_json(msg="extra_args must be a list of strings")
        return False
    for arg in extra_args:
        if not isinstance(arg, str) or not arg or _has_forbidden_chars(arg):
            module.fail_json(msg="invalid element in extra_args")
            return False

    for user_opt in ("install_user", "work_profile_user"):
        user_val = str(params.get(user_opt, "0"))
        if _has_forbidden_chars(user_val) or not _USER_ID_RE.fullmatch(user_val):
            module.fail_json(msg="invalid %s" % user_opt)
            return False

    ks_pass = params.get("keystore_pass")
    if ks_pass is not None and _has_forbidden_chars(ks_pass):
        module.fail_json(msg="invalid keystore_pass")
        return False

    key_alias = params.get("key_alias")
    if key_alias is not None and (not key_alias or _has_forbidden_chars(key_alias) or key_alias.startswith("-")):
        module.fail_json(msg="invalid key_alias")
        return False

    for t_opt in ("install_timeout", "download_timeout", "detached_timeout"):
        t_val = params.get(t_opt)
        if not isinstance(t_val, int) or isinstance(t_val, bool) or not (1 <= t_val <= MAX_TIMEOUT_SECONDS):
            module.fail_json(msg="%s must be an integer between 1 and %d" % (t_opt, MAX_TIMEOUT_SECONDS))
            return False
    return True


def _invoke_run_command(module, cmd, **kwargs):
    kwargs.setdefault("use_unsafe_shell", False)
    kwargs.setdefault("expand_user_and_vars", False)
    try:
        result = module.run_command(cmd, **kwargs)
    except (OSError, ValueError, TypeError) as exc:
        module.fail_json(msg="command execution failed: %s" % _sanitize_diagnostic(str(exc)))
        return 1, "", "command execution failed"
    if (
        not isinstance(result, tuple)
        or len(result) != 3
        or not isinstance(result[0], int)
        or isinstance(result[0], bool)
        or not isinstance(result[1], str)
        or not isinstance(result[2], str)
    ):
        module.fail_json(msg="command execution returned an invalid result")
        return 1, "", "invalid command result"
    return result


def _safe_runner(module):
    def _run(cmd, **kwargs):
        return _invoke_run_command(module, cmd, **kwargs)

    return _run


# Google Play Protect intercepts adb installs with an on-device "unsafe app
# blocked" dialog that nobody is there to tap (observed live 2026-10-03 on
# s24 installing com.termux.tasker: the install hung until timeout). These
# two global settings gate that scan for adb installs; both default to 1.
ADB_INSTALL_VERIFIER_KEYS = ("verifier_verify_adb_installs", "package_verifier_enable")


def read_verifier_settings(run_command, device):
    """Read the Play Protect adb-install verifier settings, keyed by name.

    An unset setting reads back as the literal string "null"; keep it so the
    restore can distinguish "was unset" from "was 0"/"was 1".
    """

    values = {}
    for key in ADB_INSTALL_VERIFIER_KEYS:
        rc, out, _err = adb_shell(run_command, device, "settings get global %s" % key)
        values[key] = out.strip() if rc == 0 else "null"
    return values


def write_verifier_settings(run_command, device, values):
    for key, value in values.items():
        if key not in ADB_INSTALL_VERIFIER_KEYS:
            continue
        if value == "null":
            adb_shell(run_command, device, "settings delete global %s" % key)
        elif not _has_forbidden_chars(str(value)):
            adb_shell(run_command, device, "settings put global %s %s" % (key, shlex.quote(str(value))))


DETACHED_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_.]+$")
DETACHED_DONE_RE = re.compile(r"^stayturgid-pm-rc=(\d+)\s*$", re.M)
DETACHED_POLL_SECONDS = 5
DETACHED_PROBE_TIMEOUT = 15
DETACHED_VERSION_ATTEMPTS = 3


def _now():
    return time.monotonic()


def _sleep(seconds):
    time.sleep(seconds)


def detached_script(package, user, installer, extra_args, verifier_before):
    """The on-device script for a detached install, as one sh command line.

    Order matters: the verifier restore and the APK removal run before the log
    appears, so a log on the device means the device state is final. The log is
    written aside and moved into place, so a reader never sees a partial one.
    """

    apk = "/data/local/tmp/stayturgid-%s.apk" % package
    log = "/data/local/tmp/stayturgid-%s.log" % package
    install = ["pm", "install", "-r", "--user", user]
    if installer:
        install += ["-i", installer]
    install += list(extra_args) + [apk]
    steps = ["settings put global %s 0" % key for key in ADB_INSTALL_VERIFIER_KEYS]
    steps.append("%s > %s.part 2>&1; rc=$?" % (" ".join(shlex.quote(a) for a in install), shlex.quote(log)))
    for key, value in verifier_before.items():
        if key not in ADB_INSTALL_VERIFIER_KEYS:
            continue
        if value == "null":
            steps.append("settings delete global %s" % key)
        elif not _has_forbidden_chars(str(value)):
            steps.append("settings put global %s %s" % (key, shlex.quote(str(value))))
    steps.append("rm -f %s" % shlex.quote(apk))
    steps.append('echo "stayturgid-pm-rc=$rc" >> %s.part' % shlex.quote(log))
    steps.append("mv -f %s.part %s" % (shlex.quote(log), shlex.quote(log)))
    # setsid, where the device has it, moves the script out of adbd's process
    # group so a dropped connection cannot signal it; nohup covers SIGHUP.
    return "nohup $(command -v setsid) sh -c %s </dev/null >/dev/null 2>&1 &" % shlex.quote("; ".join(steps))


def install_detached(module, device, package, apk, user, install_timeout):
    """Install apk through a detached on-device script; returns the reason string."""

    if not DETACHED_PACKAGE_RE.match(package) or ".." in package:
        module.fail_json(msg="detached_install: package %r is not a plain package id" % package)
        return ""
    remote_apk = "/data/local/tmp/stayturgid-%s.apk" % package
    remote_log = "/data/local/tmp/stayturgid-%s.log" % package
    run_command = _safe_runner(module)
    timeout = module.params["detached_timeout"]

    rc, _out, err = adb_shell(run_command, device, "rm -f %s %s.part" % (remote_log, remote_log))
    if rc != 0:
        module.fail_json(
            msg="detached install: could not clear the old log on %s: %s" % (device, _sanitize_diagnostic(err))
        )
        return ""

    verifier_before = read_verifier_settings(run_command, device)
    sys.stderr.write("🚨📱🚨 USING — %s — detached install %s — ~%d min\n" % (device, package, max(timeout // 60, 1)))
    rc, out, err = run_command_with_timeout(
        run_command,
        ["adb", "-s", device, "push", apk, remote_apk],
        timeout=install_timeout,
        get_bin_path_fn=module.get_bin_path,
    )
    if rc != 0:
        sys.stderr.write("🟢📱🟢 FREE — %s — detached install aborted\n" % device)
        module.fail_json(
            msg="detached install: adb push failed (rc=%d): %s"
            % (rc, _sanitize_diagnostic(normalize_adb_output(out + err)))
        )
        return ""

    script = detached_script(package, user, module.params["installer"], module.params["extra_args"], verifier_before)
    # The connection may drop the moment the script's pm install replaces the
    # app, so a non-zero rc here is not proof that the script never started.
    start_rc, _out, start_err = adb_shell(run_command, device, script)
    if start_rc != 0:
        module.warn(
            "detached install: starting the script returned rc=%d (%s); polling anyway"
            % (start_rc, _sanitize_diagnostic(start_err))
        )

    deadline = _now() + timeout
    log = None
    while True:
        if ":" in device:
            adb_connect(run_command, device, timeout=DETACHED_PROBE_TIMEOUT)
        rc, out, _err = adb_shell(run_command, device, "cat %s" % remote_log, timeout=DETACHED_PROBE_TIMEOUT)
        if rc == 0 and DETACHED_DONE_RE.search(normalize_adb_output(out)):
            log = normalize_adb_output(out)
            break
        if _now() >= deadline:
            break
        _sleep(DETACHED_POLL_SECONDS)
    sys.stderr.write("🟢📱🟢 FREE — %s — detached install finished\n" % device)

    if log is None:
        module.fail_json(
            msg="detached install: device did not come back within %d s; the install may still have completed: "
            "check versionName (script start rc=%d)" % (timeout, start_rc)
        )
        return ""

    done_match = DETACHED_DONE_RE.search(log)
    if done_match is None:
        module.fail_json(msg="detached install: missing completion marker in log")
        return ""
    pm_rc = int(done_match.group(1))
    ok, reason = parse_install_result(DETACHED_DONE_RE.sub("", log))
    adb_shell(run_command, device, "rm -f %s" % remote_log)
    if pm_rc != 0 or not ok:
        fail_install(module, package, reason)
        return ""

    after = read_verifier_settings(run_command, device)
    if after != verifier_before:
        module.warn(
            "detached install: verifier settings %s differ from before (%s); restoring"
            % (_sanitize_diagnostic(str(after)), _sanitize_diagnostic(str(verifier_before)))
        )
        write_verifier_settings(run_command, device, verifier_before)

    expected = module.params["version_name"]
    if expected:
        current = None
        for attempt in range(DETACHED_VERSION_ATTEMPTS):
            current = installed_version(run_command, device, package)
            if current is not None:
                break
            _sleep(DETACHED_POLL_SECONDS)
        if current != expected:
            module.fail_json(
                msg="detached install reported Success but %s is at versionName %r, not %r"
                % (package, current, expected)
            )
            return ""
    return _sanitize_diagnostic(reason)


def fail_install(module, package, reason):
    safe_reason = _sanitize_diagnostic(reason)
    if "INSTALL_FAILED_VERSION_DOWNGRADE" in safe_reason:
        module.fail_json(
            msg="adb install failed: %s: the device has a newer %s than the configured APK; "
            "not uninstalling it (that would lose its data). Update the pin, or downgrade by hand."
            % (safe_reason, package)
        )
        return
    module.fail_json(msg="adb install failed: %s" % safe_reason)


def installed_base_apk(run_command, device, package):
    """Path of the package's unique installed base.apk, or None when unreadable."""
    rc, out, _err = adb_shell(run_command, device, "pm path %s" % package)
    if rc != 0:
        return None
    paths = [
        line.strip()[len("package:") :]
        for line in normalize_adb_output(out).splitlines()
        if line.strip().startswith("package:")
    ]
    base = [
        path
        for path in paths
        if path.startswith("/")
        and path.endswith("/base.apk")
        and not _has_forbidden_chars(path)
        and not _has_traversal_segment(path)
    ]
    return base[0] if len(base) == 1 else None


def installed_sha256(run_command, device, package):
    """SHA-256 of the package's installed base.apk, or None when unreadable."""
    base = installed_base_apk(run_command, device, package)
    if not base:
        return None
    rc, out, _err = adb_shell(run_command, device, "sha256sum %s" % shlex.quote(base))
    if rc != 0:
        return None
    fields = normalize_adb_output(out).split()
    if fields and _SHA256_HEX_RE.fullmatch(fields[0]):
        return fields[0]
    return None


def _gh_memory_path(repo, pattern, tag_prefix=None, skip_prereleases=False):
    """Memory file of one gh_latest entry. The keys of entries without a filter are unchanged."""
    key = "%s\0%s" % (repo, pattern or "")
    if tag_prefix:
        key += "\0prefix=%s" % tag_prefix
    if skip_prereleases:
        key += "\0stable"
    token = hashlib.sha256(key.encode()).hexdigest()[:16]
    return os.path.join(APK_CACHE_DIR, "gh-latest", token + ".json")


def _remember_gh_release(repo, pattern, tag, digest, tag_prefix=None, skip_prereleases=False):
    """Record the newest release a lookup resolved, so an outage can reuse the cached APK."""
    if not _is_valid_tag(str(tag)) or not isinstance(digest, str) or not _SHA256_HEX_RE.fullmatch(digest):
        return
    path = _gh_memory_path(repo, pattern, tag_prefix, skip_prereleases)
    try:
        payload = json.dumps({"tag": tag, "sha256": digest}, allow_nan=False).encode("utf-8")
        _atomic_write_bytes(path, payload)
    except (OSError, ValueError, TypeError):
        pass  # a missing memory only removes the outage fallback


def _read_gh_memory(repo, pattern, tag_prefix=None, skip_prereleases=False):
    """(tag, sha256) recorded for repo/pattern, or None when there is no usable record."""
    path = _gh_memory_path(repo, pattern, tag_prefix, skip_prereleases)
    try:
        raw = _read_file_bounded(path, MAX_MEMORY_JSON_BYTES, require_private=True)
        seen = _safe_json_loads(raw, max_bytes=MAX_MEMORY_JSON_BYTES, max_depth=MAX_JSON_DEPTH)
        if not isinstance(seen, dict):
            return None
        tag, digest = seen["tag"], seen["sha256"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError, UnicodeDecodeError):
        return None
    if not (
        isinstance(tag, str) and _is_valid_tag(tag) and isinstance(digest, str) and _SHA256_HEX_RE.fullmatch(digest)
    ):
        return None
    return tag, digest


def _cached_apk_ok(digest):
    if not isinstance(digest, str) or not _SHA256_HEX_RE.fullmatch(digest):
        return False
    cached = os.path.join(APK_CACHE_DIR, digest + ".apk")
    if not _is_regular_file(cached, require_private=True):
        return False
    try:
        return _sha256_of(cached, require_private=True) == digest
    except (OSError, ValueError):
        return False


def _recall_gh_release(repo, pattern, tag_prefix=None, skip_prereleases=False):
    """(tag, sha256) last resolved for repo/pattern, when its APK is still in the cache, else None."""
    seen = _read_gh_memory(repo, pattern, tag_prefix, skip_prereleases)
    if seen and _cached_apk_ok(seen[1]):
        return seen
    return None


def _pinned_gh_release(module, repo, pattern, tag_prefix=None, skip_prereleases=False):
    """The remembered fleet release of repo/pattern without asking GitHub; fails rather than guess."""
    memory = _gh_memory_path(repo, pattern, tag_prefix, skip_prereleases)
    seen = _read_gh_memory(repo, pattern, tag_prefix, skip_prereleases)
    if not seen:
        module.fail_json(
            msg="gh_latest_pin_to_cache: no release remembered for %s %r (%s); run once without pinning "
            "on a host that can reach GitHub" % (repo, pattern, memory)
        )
        return "", ""
    tag, digest = seen
    if not _cached_apk_ok(digest):
        module.fail_json(
            msg="gh_latest_pin_to_cache: the fleet release %s of %s %r is remembered in %s but its APK %s "
            "is missing or does not match sha256:%s"
            % (tag, repo, pattern, memory, os.path.join(APK_CACHE_DIR, digest + ".apk"), digest)
        )
        return "", ""
    module.warn("pinned to the cached fleet release %s of %s; GitHub was not consulted" % (tag, repo))
    return tag, digest


def _tag_version(tag, tag_prefix):
    """Number of a tag that is exactly tag_prefix + a plain integer (ASCII digits, no dots), else None."""
    if not re.fullmatch(re.escape(tag_prefix) + r"[0-9]+", tag, re.ASCII):
        return None
    return int(tag[len(tag_prefix) :])


def select_gh_release(releases, tag_prefix=None, skip_prereleases=False):
    """The newest published release that passes the filters, from a newest-first release list, or None.

    With tag_prefix "newest" is the highest version number in the tag, not the first the API lists, so
    a release re-created on an old tag (listed first because it is recent) never beats the real newest.
    """
    best, best_version = None, None
    for release in releases:
        if not isinstance(release, dict):
            continue
        if release.get("draft"):
            continue
        if skip_prereleases and release.get("prerelease"):
            continue
        if not tag_prefix:
            return release
        version = _tag_version(str(release.get("tag_name") or ""), tag_prefix)
        if version is not None and (best_version is None or version > best_version):
            best, best_version = release, version
    return best


def gh_newest_release(
    module, repo, pattern, installed=False, pin_to_cache=False, tag_prefix=None, skip_prereleases=False
):
    """Return (tag, sha256 hex or None, remember_after_install) for the matching asset.

    GitHub lists releases newest first (prereleases included, so a republished
    C(nightly) tag counts, unless skip_prereleases is set). With tag_prefix only releases whose tag
    starts with it are considered. The digest is the one GitHub computed for the asset
    (C(sha256:<hex>)); older assets have none.

    When GitHub cannot be reached (DNS, outage, rate limit) the release last resolved for
    this repo and pattern is reused if its APK is still in the checksum cache; failing that,
    an app that is already installed is left alone. Both paths warn; only a first install
    with nothing cached fails (a flapping resolver cost three m11 deploys on 2026-11-20).

    With pin_to_cache GitHub is not asked at all: the remembered release is used or the call fails.
    """
    if pin_to_cache:
        return (*_pinned_gh_release(module, repo, pattern, tag_prefix, skip_prereleases), False)
    gh = module.get_bin_path("gh", required=True)
    # A filter can skip past the newest releases, so look at more of them.
    per_page = 100 if (tag_prefix or skip_prereleases) else 10
    rc, out, err = run_command_with_timeout(
        _safe_runner(module),
        [gh, "api", "repos/%s/releases?per_page=%d" % (repo, per_page)],
        timeout=60,
        get_bin_path_fn=module.get_bin_path,
    )
    if rc != 0:
        reason = _sanitize_diagnostic(err or out, max_len=500)
        recalled = _recall_gh_release(repo, pattern, tag_prefix, skip_prereleases)
        if recalled:
            module.warn("could not list releases of %s (%s); using cached %s" % (repo, reason, recalled[0]))
            return (*recalled, False)
        if installed:
            module.warn("could not list releases of %s (%s); leaving the installed build" % (repo, reason))
            module.exit_json(changed=False, reason="GitHub unreachable; installed build left as is")
            return "", None, False
        module.fail_json(msg="could not list releases of %s: %s" % (repo, reason))
        return "", None, False
    try:
        parsed_releases = _safe_json_loads(out, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH)
        if not isinstance(parsed_releases, list):
            raise ValueError("release list must be a JSON array")
        release = select_gh_release(parsed_releases, tag_prefix, skip_prereleases)
    except (ValueError, TypeError, AttributeError, RecursionError):
        module.fail_json(msg="unparseable release list for %s" % repo)
        return "", None, False
    if release is None:
        filters = []
        if tag_prefix:
            filters.append("tag prefix %r" % tag_prefix)
        if skip_prereleases:
            filters.append("no prereleases")
        module.fail_json(
            msg="%s has no published release%s" % (repo, " with " + " and ".join(filters) if filters else "")
        )
        return "", None, False
    tag = release.get("tag_name")
    assets = release.get("assets") or []
    if not isinstance(assets, list):
        module.fail_json(msg="unparseable assets list for %s %s" % (repo, _sanitize_diagnostic(str(tag))))
        return "", None, False
    matches = [
        a
        for a in assets
        if isinstance(a, dict)
        and isinstance(a.get("name", ""), str)
        and fnmatch.fnmatch(a.get("name", ""), pattern or "*.apk")
    ]
    if not isinstance(tag, str) or not _is_valid_tag(tag) or len(matches) != 1:
        module.fail_json(
            msg="newest release %s of %s has %d assets matching %r, expected 1"
            % (_sanitize_diagnostic(str(tag)), repo, len(matches), pattern)
        )
        return "", None, False
    digest = matches[0].get("digest") or ""
    if not digest:
        return tag, None, False
    if not isinstance(digest, str):
        module.fail_json(msg="unexpected digest type on %s %s" % (repo, tag))
        return "", None, False
    wanted = _wanted_sha256(digest)
    if not digest.startswith("sha256:") or not _SHA256_HEX_RE.fullmatch(wanted):
        module.fail_json(msg="unexpected digest %r on %s %s" % (_sanitize_diagnostic(digest), repo, tag))
        return "", None, False
    if module.params["signer_sha256"]:
        return tag, wanted, True
    _remember_gh_release(repo, pattern, tag, wanted, tag_prefix, skip_prereleases)
    return tag, wanted, False


def installed_version(run_command, device, package):
    rc, out, _err = adb_shell(run_command, device, "dumpsys package %s | grep versionName" % package)
    if rc != 0:
        return None
    text = normalize_adb_output(out)
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("versionName="):
            return line.split("=", 1)[1]
    return None


def download_url(module, url):
    if not _is_valid_http_url(url, allow_http=True):
        module.fail_json(msg="invalid download url: %s" % _sanitize_diagnostic(str(url)))
        return ""
    resp, info = fetch_url(module, url)
    status = info.get("status") if isinstance(info, dict) else None
    if status != 200 or resp is None:
        module.fail_json(msg="download failed (%s): %s" % (status, _sanitize_diagnostic(url)))
        return ""
    fd, tmp_path = tempfile.mkstemp(dir=module.tmpdir, suffix=".apk")
    total = 0
    try:
        os.fchmod(fd, 0o600)
        while total <= MAX_DOWNLOAD_BYTES:
            chunk = resp.read(min(_HASH_CHUNK_BYTES, MAX_DOWNLOAD_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_DOWNLOAD_BYTES:
                raise ValueError("download exceeds maximum allowed size")
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        return tmp_path
    except (OSError, ValueError, TypeError) as exc:
        if fd != -1:
            os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        module.fail_json(msg="download failed: %s" % _sanitize_diagnostic(str(exc)))
        return ""
    finally:
        close_fn = getattr(resp, "close", None)
        if callable(close_fn):
            close_fn()


try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
        DEFAULT_FAST_TIMEOUT,
        DEFAULT_SLOW_TIMEOUT,
        run_command_with_timeout,
    )
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    _adb_timeout_mod = importlib.import_module("adb_timeout")
    DEFAULT_FAST_TIMEOUT = _adb_timeout_mod.DEFAULT_FAST_TIMEOUT
    DEFAULT_SLOW_TIMEOUT = _adb_timeout_mod.DEFAULT_SLOW_TIMEOUT
    run_command_with_timeout = _adb_timeout_mod.run_command_with_timeout


# One aria2c transfer for the whole download window. A slow link used to be
# abandoned: --lowest-speed-limit=20K closed connections, --quiet hid why, and
# a failure deleted the partial and started up to three single-stream
# `gh release download` attempts. On 2026-10-22 an 8-way fetch stalled while a
# 4-way fetch of the same GitHub CDN assets completed, so the split stays at 4.
# --timeout here is aria2c's connect timeout, not the deploy window.
ARIA2C_ARGS = [
    "--continue=true",
    "--auto-file-renaming=false",
    "--max-connection-per-server=4",
    "--split=4",
    "--min-split-size=4M",
    "--max-tries=10",
    "--retry-wait=5",
    "--timeout=60",
    "--file-allocation=none",
    "--console-log-level=warn",
    "--summary-interval=0",
]


def gh_asset(module, gh, repo, tag, pattern):
    """(name, url) of the one release asset matching pattern, or None."""
    if not _is_valid_tag(tag):
        return None
    rc, out, _err = run_command_with_timeout(
        _safe_runner(module),
        [gh, "release", "view", tag, "--repo", repo, "--json", "assets"],
        timeout=60,
        get_bin_path_fn=module.get_bin_path,
    )
    if rc != 0:
        return None
    try:
        parsed = _safe_json_loads(out, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH)
        if not isinstance(parsed, dict):
            return None
        assets = parsed["assets"]
        if not isinstance(assets, list):
            return None
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    matches = [
        a
        for a in assets
        if isinstance(a, dict)
        and isinstance(a.get("name", ""), str)
        and fnmatch.fnmatch(a.get("name", ""), pattern or "*.apk")
    ]
    if len(matches) != 1 or not matches[0].get("url"):
        return None
    name, url = matches[0].get("name"), matches[0].get("url")
    if not _is_safe_filename(name) or not _is_valid_http_url(url, allow_http=False):
        return None
    return name, url


def _apk_partial_dir(module, repo, tag, pattern):
    """Stable directory for one release asset, so a later deploy can resume it.

    The key matches control/bin/prefetch_pins.py. A gh_latest download also keys
    on the published digest: the republished C(nightly) tag must not continue
    the previous build's file.
    """
    if module.params.get("gh_latest") and module.params.get("checksum"):
        pattern = "%s@%s" % (pattern or "", module.params["checksum"])
    token = hashlib.sha256(("%s\0%s\0%s" % (repo, tag or "", pattern or "")).encode()).hexdigest()[:16]
    partials_root = os.path.join(APK_CACHE_DIR, "partials")
    _ensure_private_dir(APK_CACHE_DIR)
    _ensure_private_dir(partials_root)
    path = os.path.join(partials_root, token)
    _ensure_private_dir(path)
    return path


def _download_failure(module, name, window, dest, rc, out, err):
    detail = _sanitize_diagnostic(err or out or "")
    safe_name = _sanitize_diagnostic(str(name))
    if rc == 124:
        module.fail_json(
            msg=(
                "download of %s did not finish within %ds. The transfer was stopped. "
                "The partial file was kept at %s and the next deploy continues it. %s"
                % (safe_name, window, dest, detail[:500])
            )
        )
        return
    module.fail_json(
        msg=(
            "download of %s failed. The partial file was kept at %s and the next deploy continues it. %s"
            % (safe_name, dest, (detail or "exit %s" % rc)[:500])
        )
    )


def _fetch_helper(module):
    """Path of the shared fetcher when a deploy asked for it, else None."""
    root = os.environ.get("STAYTURGID_REPO_ROOT", "").strip()
    host = os.environ.get("STAYTURGID_FETCH_SSH_HOST", "").strip()
    if not root or not host or _has_forbidden_chars(root) or _has_forbidden_chars(host):
        return None
    helper = os.path.join(root, "control", "bin", "fetch_asset.py")
    if not _is_regular_file(helper, require_private=False):
        return None
    return helper


def download_gh_release(module, repo, pattern, tag):
    """Download one release asset. Never discards a partial to start another tool."""
    gh = module.get_bin_path("gh", required=True)
    window = int(module.params["download_timeout"])
    if not (1 <= window <= MAX_TIMEOUT_SECONDS):
        module.fail_json(msg="download_timeout must be an integer between 1 and %d" % MAX_TIMEOUT_SECONDS)
        return ""
    aria2c = module.get_bin_path("aria2c")
    asset = gh_asset(module, gh, repo, tag, pattern) if aria2c and tag else None
    safe_run = _safe_runner(module)
    if aria2c and asset:
        name, url = asset
        try:
            destdir = _apk_partial_dir(module, repo, tag, pattern)
        except OSError as exc:
            module.fail_json(msg="cannot prepare partial download directory: %s" % _sanitize_diagnostic(str(exc)))
            return ""
        dest = os.path.join(destdir, name)
        helper = _fetch_helper(module)
        if helper:
            # The helper owns the one transfer (fast host, else aria2). Its failure
            # is the deploy failure: do not start gh or a second aria2 on the same file.
            python = module.get_bin_path("python3") or "python3"
            rc, out, err = run_command_with_timeout(
                safe_run,
                [python, helper, "--url", url, "--dest", dest, "--timeout", str(window)],
                timeout=window,
                get_bin_path_fn=module.get_bin_path,
                what="download",
            )
            if rc == 0 and _is_regular_file(dest, require_private=True) and not os.path.exists(dest + ".aria2"):
                return dest
            _download_failure(module, name, window, dest, rc, out, err)
            return ""
        rc, out, err = run_command_with_timeout(
            safe_run,
            [aria2c] + ARIA2C_ARGS + ["--dir", destdir, "--out", name, url],
            timeout=window,
            get_bin_path_fn=module.get_bin_path,
            what="download",
        )
        complete = rc == 0 and _is_regular_file(dest, require_private=True) and not os.path.exists(dest + ".aria2")
        if complete:
            return dest
        _download_failure(module, name, window, dest, rc, out, err)
        return ""
    destdir = tempfile.mkdtemp(dir=module.tmpdir)
    cmd = [gh, "release", "download"]
    if tag:
        if not _is_valid_tag(tag):
            module.fail_json(msg="invalid gh_tag")
            return ""
        cmd.append(tag)
    cmd += ["--repo", repo, "--pattern", pattern or "*.apk", "--dir", destdir]
    rc, out, err = run_command_with_timeout(
        safe_run,
        cmd,
        timeout=window,
        get_bin_path_fn=module.get_bin_path,
        what="download",
    )
    apks = []
    if rc == 0:
        try:
            entries = sorted(os.listdir(destdir))
        except OSError as exc:
            module.fail_json(msg="cannot list downloaded assets: %s" % _sanitize_diagnostic(str(exc)))
            return ""
        for entry in entries:
            if not _is_safe_filename(entry) or not entry.lower().endswith(".apk"):
                continue
            candidate = os.path.join(destdir, entry)
            if _is_regular_file(candidate, require_private=True):
                apks.append(candidate)
    if rc == 0 and apks:
        return apks[0]
    label = pattern or repo
    _download_failure(module, label, window, destdir, rc, out, err)
    return ""


def _wanted_sha256(expected):
    wanted = expected.strip()
    if wanted.startswith("sha256:"):
        wanted = wanted[len("sha256:") :]
    return wanted.lower()


def _sha256_of(path, require_private=False):
    digest = hashlib.sha256()
    fd = _open_regular_read(path, require_private=require_private)
    total = 0
    try:
        while total <= MAX_APK_HASH_BYTES:
            want = min(_HASH_CHUNK_BYTES, MAX_APK_HASH_BYTES + 1 - total)
            chunk = os.read(fd, want)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_APK_HASH_BYTES:
                raise ValueError("file exceeds maximum allowed size")
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


APK_CACHE_DIR = os.path.expanduser("~/.cache/stayturgid/apks")


def cached_download(module, fetch):
    """Return the verified private APK path to callers that only need the file."""
    apk, _code = _verified_cached_download(module, fetch, tag_code=None)
    return apk


def _open_lock_file(lock_path, timeout=_LOCK_TIMEOUT_SECONDS, max_retries=_LOCK_MAX_RETRIES):
    flags = os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK
    deadline = _now() + timeout
    uid = os.geteuid()
    for _attempt in range(max_retries):
        fd = os.open(lock_path, flags, 0o600)
        acquired = False
        keep = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError("lock path is not a regular file")
            if st.st_nlink != 1:
                raise OSError("lock file has unexpected hardlinks")
            if st.st_uid != uid:
                raise OSError("lock file owner mismatch")
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                        raise
                    if _now() >= deadline:
                        raise TimeoutError("timed out acquiring lock file") from exc
                    _sleep(_LOCK_POLL_SECONDS)
            try:
                path_st = os.lstat(lock_path)
            except FileNotFoundError:
                if _now() >= deadline:
                    raise TimeoutError("timed out acquiring lock file")
                continue
            if (
                not stat.S_ISREG(path_st.st_mode)
                or path_st.st_nlink != 1
                or path_st.st_uid != uid
                or path_st.st_dev != st.st_dev
                or path_st.st_ino != st.st_ino
            ):
                if _now() >= deadline:
                    raise TimeoutError("timed out acquiring lock file")
                continue
            keep = True
            return fd
        finally:
            if not keep:
                if acquired:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                os.close(fd)
    raise OSError("lock file changed too many times while acquiring lock")


def _cache_lock_timeout(module):
    """Return a lock-wait budget that outlasts a holder's transfer and verification window."""
    params = getattr(module, "params", None)
    if not isinstance(params, dict):
        return _LOCK_TIMEOUT_SECONDS
    windows = []
    for key in ("download_timeout", "install_timeout"):
        val = params.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            windows.append(min(float(val), float(MAX_TIMEOUT_SECONDS)))
    if not windows:
        return _LOCK_TIMEOUT_SECONDS
    # Cover gh_asset (60s), apksigner/aapt2 (2 * DEFAULT_FAST_TIMEOUT), hashing, and atomic copies.
    headroom = 60.0 + (2.0 * DEFAULT_FAST_TIMEOUT) + _LOCK_TIMEOUT_SECONDS
    return max(windows) + headroom


def _verified_cached_download(module, fetch, tag_code):
    """Return a private APK copy and its verified version code, downloading it at most once.

    Every host in a play runs this task at once on the control node, so a 263 MB APK used to be
    downloaded four times in parallel and timed out (2026-10-18). The verified file is kept as
    <sha256>.apk; a lock makes the other hosts wait for the first download. Each caller gets its own
    copy because resign_apk rewrites the file in place. Without a checksum there is no safe key.
    """
    expected = module.params["checksum"]
    wanted = _wanted_sha256(expected) if expected else ""
    if not _SHA256_HEX_RE.fullmatch(wanted):
        apk = fetch()
        verify_sha256(module, apk, expected)
        return apk, verify_signer_and_package(module, apk, tag_code)
    try:
        _ensure_private_dir(APK_CACHE_DIR)
    except OSError as exc:
        module.fail_json(msg="cannot prepare APK cache directory: %s" % _sanitize_diagnostic(str(exc)))
        return "", None
    cached = os.path.join(APK_CACHE_DIR, wanted + ".apk")
    lock_timeout = _cache_lock_timeout(module)
    lock_fd = -1
    locked = False
    try:
        lock_fd = _open_lock_file(cached + ".lock", timeout=lock_timeout)
        locked = True
        cache_hit = False
        if _is_regular_file(cached, require_private=True):
            try:
                cache_hit = _sha256_of(cached, require_private=True) == wanted
            except (OSError, ValueError):
                cache_hit = False
        if cache_hit:
            code = verify_signer_and_package(module, cached, tag_code)
        else:
            apk = fetch()
            verify_sha256(module, apk, expected)
            code = verify_signer_and_package(module, apk, tag_code)
            _copy_file_atomic(apk, cached, require_src_private=False, max_bytes=MAX_APK_HASH_BYTES)
        copy = os.path.join(tempfile.mkdtemp(dir=module.tmpdir), wanted + ".apk")
        _copy_file_atomic(cached, copy, require_src_private=True, max_bytes=MAX_APK_HASH_BYTES)
        return copy, code
    except (OSError, ValueError) as exc:
        module.fail_json(msg="APK cache error: %s" % _sanitize_diagnostic(str(exc)))
        return "", None
    finally:
        if locked and lock_fd != -1:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        if lock_fd != -1:
            os.close(lock_fd)


def verify_sha256(module, apk_path, expected):
    if not expected:
        return
    wanted = _wanted_sha256(expected)
    try:
        actual = _sha256_of(apk_path, require_private=False)
    except (OSError, ValueError) as exc:
        module.fail_json(msg="cannot hash APK for checksum verification: %s" % _sanitize_diagnostic(str(exc)))
        return
    if actual != wanted:
        module.fail_json(msg="APK checksum mismatch: expected sha256:%s, got sha256:%s" % (wanted, actual))


def verify_signer_and_package(module, apk_path, expected_version_code=None):
    """Refuse an APK whose signer is not signer_sha256 or whose package is not the one being installed."""
    wanted = (module.params.get("signer_sha256") or "").lower()
    if not wanted:
        return None
    if not _SHA256_HEX_RE.fullmatch(wanted):
        module.fail_json(msg="signer_sha256 must be a 64-character hex SHA-256")
        return None
    if not _is_regular_file(apk_path, require_private=False):
        module.fail_json(msg="APK path is not a regular file: %s" % _sanitize_diagnostic(str(apk_path)))
        return None
    apksigner = module.params.get("apksigner_bin")
    if not apksigner:
        apksigner = os.path.join(
            os.path.expanduser("~"), "Library", "Android", "sdk", "build-tools", "36.0.0", "apksigner"
        )
    aapt2 = os.path.join(os.path.dirname(apksigner), "aapt2")
    for tool in (apksigner, aapt2):
        if not os.path.isfile(tool):
            module.fail_json(msg="signer_sha256 needs %s (set apksigner_bin to the SDK build-tools apksigner)" % tool)
            return None
    safe_run = _safe_runner(module)
    rc, out, err = run_command_with_timeout(
        safe_run,
        [apksigner, "verify", "--print-certs", apk_path],
        timeout=DEFAULT_FAST_TIMEOUT,
        get_bin_path_fn=module.get_bin_path,
    )
    if rc != 0:
        module.fail_json(msg="apksigner verify failed for the APK: %s" % _sanitize_diagnostic(err or out, max_len=300))
        return None
    signers = set(re.findall(r"certificate SHA-256 digest: ([0-9a-fA-F]{64})", out))
    if {s.lower() for s in signers} != {wanted}:
        module.fail_json(
            msg="the APK is not signed by the pinned certificate sha256:%s (it carries %s); not installing"
            % (wanted, ", ".join(sorted(signers)) or "none")
        )
        return None
    rc, out, err = run_command_with_timeout(
        safe_run,
        [aapt2, "dump", "badging", apk_path],
        timeout=DEFAULT_FAST_TIMEOUT,
        get_bin_path_fn=module.get_bin_path,
    )
    found = re.search(r"package: name='([^']+)'(?: versionCode='(\d+)')?", out) if rc == 0 else None
    if not found or found.group(1) != module.params["package"]:
        reported = _sanitize_diagnostic(found.group(1), max_len=200) if found else "unreadable"
        module.fail_json(msg="the APK is package %r, not %r; not installing" % (reported, module.params["package"]))
        return None
    if expected_version_code is not None and found.group(2) != str(expected_version_code):
        module.fail_json(
            msg="the APK has versionCode %s but its release tag says %s (an old build under a new tag?); "
            "not installing" % (found.group(2), expected_version_code)
        )
        return None
    entry = module.params.get("required_apk_entry")
    if entry:
        if _has_forbidden_chars(entry) or entry.startswith("/") or "\\" in entry or _has_traversal_segment(entry):
            module.fail_json(msg="invalid required_apk_entry")
            return None
        try:
            with zipfile.ZipFile(apk_path) as archive:
                member = archive.getinfo(entry)
                valid_entry = not member.is_dir() and member.file_size > 0
        except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, KeyError, ValueError, RuntimeError):
            valid_entry = False
        if not valid_entry:
            module.fail_json(msg="signed APK of %s lacks required file %r" % (module.params["package"], entry))
            return None
    return int(found.group(2)) if found.group(2) else None


def pull_installed_apk(module, device, package):
    base = installed_base_apk(_safe_runner(module), device, package)
    if not base:
        module.fail_json(msg="cannot locate installed base APK of %s for verification" % package)
        return ""
    path = os.path.join(tempfile.mkdtemp(dir=module.tmpdir), "installed.apk")
    rc, out, err = run_command_with_timeout(
        _safe_runner(module),
        ["adb", "-s", device, "pull", base, path],
        timeout=module.params["install_timeout"],
        get_bin_path_fn=module.get_bin_path,
    )
    if rc or not _is_regular_file(path, require_private=True):
        module.fail_json(
            msg="cannot read installed APK of %s for verification: %s"
            % (package, _sanitize_diagnostic(err or out, max_len=300))
        )
        return ""
    return path


def guard_pinned_uninstall(module, device, package, candidate_code):
    """A clean install bypasses Android's signature and downgrade checks; perform them before removal."""
    if not module.params["signer_sha256"]:
        return
    installed_apk = pull_installed_apk(module, device, package)
    installed_code = verify_signer_and_package(module, installed_apk)
    if installed_code is None or candidate_code is None or installed_code > candidate_code:
        module.fail_json(
            msg="refusing to uninstall %s: installed versionCode %s, candidate versionCode %s"
            % (package, installed_code, candidate_code)
        )


def resign_apk(module, apk_path):
    apksigner = module.params.get("apksigner_bin")
    if not apksigner:
        home = os.path.expanduser("~")
        apksigner = os.path.join(home, "Library", "Android", "sdk", "build-tools", "36.0.0", "apksigner")
    if not os.path.isfile(apksigner):
        module.fail_json(
            msg="apksigner not found at %s; set apksigner_bin or install Android SDK build-tools" % apksigner
        )
        return

    keystore = module.params.get("keystore")
    if not keystore:
        home = os.path.expanduser("~")
        keystore = os.path.join(home, ".android", "debug.keystore")
    if not _is_regular_file(keystore, require_private=False):
        module.fail_json(msg="debug keystore not found at %s" % keystore)
        return

    keystore_pass = module.params.get("keystore_pass", "android")
    key_alias = module.params.get("key_alias", "androiddebugkey")
    if (
        _has_forbidden_chars(keystore_pass)
        or not key_alias
        or _has_forbidden_chars(key_alias)
        or key_alias.startswith("-")
    ):
        module.fail_json(msg="invalid keystore credentials")
        return

    cmd = [
        apksigner,
        "sign",
        "--ks",
        keystore,
        "--ks-pass",
        "pass:" + keystore_pass,
        "--ks-key-alias",
        key_alias,
        apk_path,
    ]
    rc, _out, err = run_command_with_timeout(
        _safe_runner(module),
        cmd,
        timeout=DEFAULT_SLOW_TIMEOUT,
        get_bin_path_fn=module.get_bin_path,
    )
    if rc != 0:
        err_text = err
        if isinstance(err_text, str) and keystore_pass:
            err_text = err_text.replace("pass:" + keystore_pass, "pass:" + _REDACTED)
            if keystore_pass != "android" and len(keystore_pass) >= 4:
                err_text = err_text.replace(keystore_pass, _REDACTED)
        module.fail_json(msg="apksigner sign failed: %s" % _sanitize_diagnostic(err_text))


def incompatible_install_failure(reason):
    """Return whether a clean retry can resolve an installed-package conflict.

    A version downgrade is deliberately not one: the device holds a newer build
    than the pin, and uninstalling it would throw away app data to go backwards.
    On 2026-10-06 that wiped Shizuku's ADB key and every grant on t2e (it ran a
    newer test build than a stale pin); the install now fails instead.
    """

    return any(
        marker in reason
        for marker in (
            "INSTALL_FAILED_DUPLICATE_PACKAGE",
            "INSTALL_FAILED_SHARED_USER_INCOMPATIBLE",
            "INSTALL_FAILED_UPDATE_INCOMPATIBLE",
        )
    )


def main():
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            package=dict(type="str", required=True),
            apk_path=dict(type="path"),
            url=dict(type="str"),
            gh_repo=dict(type="str"),
            gh_pattern=dict(type="str"),
            gh_tag=dict(type="str"),
            gh_latest=dict(type="bool", default=False),
            gh_tag_prefix=dict(type="str"),
            gh_skip_prereleases=dict(type="bool", default=False),
            gh_latest_pin_to_cache=dict(type="bool", default=False),
            version_name=dict(type="str"),
            checksum=dict(type="str"),
            force=dict(type="bool", default=False),
            clean=dict(type="bool", default=False),
            clean_on_incompatible=dict(type="bool", default=True),
            installer=dict(type="str"),
            extra_args=dict(type="list", elements="str", default=[]),
            install_user=dict(type="str", default="0"),
            work_profile=dict(type="bool", default=False),
            work_profile_user=dict(type="str", default="10"),
            connect=dict(type="bool", default=True),
            resign=dict(type="bool", default=False),
            apksigner_bin=dict(type="path"),
            signer_sha256=dict(type="str"),
            required_apk_entry=dict(type="str"),
            keystore=dict(type="path"),
            keystore_pass=dict(type="str", default="android", no_log=True),
            key_alias=dict(type="str", default="androiddebugkey"),
            install_timeout=dict(type="int", default=180),
            download_timeout=dict(type="int", default=1800),
            detached_install=dict(type="bool", default=False),
            detached_timeout=dict(type="int", default=300),
        ),
        required_one_of=[["apk_path", "url", "gh_repo"]],
        mutually_exclusive=[
            ["apk_path", "url", "gh_repo"],
            ["gh_latest", "gh_tag"],
            ["gh_latest", "checksum"],
            ["gh_latest", "version_name"],
            ["gh_tag_prefix", "gh_tag"],
        ],
        required_by={"required_apk_entry": ["signer_sha256"]},
        required_if=[["gh_latest", True, ["gh_repo"]]],
        supports_check_mode=True,
    )
    plain_run_command(module)

    if not _validate_module_params(module):
        return
    safe_run = _safe_runner(module)
    device = module.params["device"]
    package = module.params["package"]

    if not module.params["gh_latest"]:
        for option in ("gh_tag_prefix", "gh_skip_prereleases"):
            if module.params[option]:
                module.fail_json(msg="%s needs gh_latest" % option)
                return

    if module.params["detached_install"]:
        for option in ("clean", "work_profile"):
            if module.params[option]:
                module.fail_json(msg="detached_install cannot be combined with %s" % option)
                return

    if module.params["connect"] and not module.check_mode:
        adb_connect(safe_run, device)

    present = package_installed(safe_run, device, package)
    latest_tag = None
    digest = None
    installed_matches = False
    remember_after_install = False
    tag_code = None
    if module.params["gh_latest"]:
        latest_tag, digest, remember_after_install = gh_newest_release(
            module,
            module.params["gh_repo"],
            module.params["gh_pattern"],
            installed=present,
            pin_to_cache=module.params["gh_latest_pin_to_cache"],
            tag_prefix=module.params["gh_tag_prefix"],
            skip_prereleases=module.params["gh_skip_prereleases"],
        )
        module.params["gh_tag"] = latest_tag
        module.params["checksum"] = digest
        if module.params["gh_tag_prefix"]:
            tag_code = _tag_version(str(latest_tag), module.params["gh_tag_prefix"])
    if present and not module.params["force"]:
        if latest_tag:
            # Without a published digest the comparison waits for the download.
            installed_matches = bool(digest) and installed_sha256(safe_run, device, package) == digest
            if installed_matches and (not module.params["signer_sha256"] or module.check_mode):
                if module.params["signer_sha256"]:
                    installed_apk = pull_installed_apk(module, device, package)
                    verify_sha256(module, installed_apk, digest)
                    verify_signer_and_package(module, installed_apk, tag_code)
                module.exit_json(changed=False, reason="newest release %s already installed" % latest_tag)
                return
        elif module.params["version_name"]:
            current = installed_version(safe_run, device, package)
            if current == module.params["version_name"]:
                module.exit_json(changed=False, reason="version %s already installed" % current)
                return
        else:
            module.exit_json(changed=False, reason="already installed")
            return

    if module.check_mode:
        module.exit_json(changed=True, reason="would install")
        return

    if module.params["apk_path"]:
        apk = module.params["apk_path"]
        if not _is_regular_file(apk, require_private=False):
            module.fail_json(msg="apk_path not found: %s" % _sanitize_diagnostic(str(apk)))
            return
        verify_sha256(module, apk, module.params["checksum"])
        candidate_code = verify_signer_and_package(module, apk, tag_code)
    elif installed_matches:
        # Seed a cold cache from the matching device APK. cached_download validates either source's digest.
        apk, candidate_code = _verified_cached_download(
            module, lambda: pull_installed_apk(module, device, package), tag_code
        )
    elif module.params["url"]:
        apk, candidate_code = _verified_cached_download(
            module, lambda: download_url(module, module.params["url"]), tag_code
        )
    else:
        apk, candidate_code = _verified_cached_download(
            module,
            lambda: download_gh_release(
                module,
                module.params["gh_repo"],
                module.params["gh_pattern"],
                module.params["gh_tag"],
            ),
            tag_code,
        )

    def finish_verified_install(changed, reason):
        if remember_after_install:
            _remember_gh_release(
                module.params["gh_repo"],
                module.params["gh_pattern"],
                latest_tag,
                digest,
                module.params["gh_tag_prefix"],
                module.params["gh_skip_prereleases"],
            )
        module.exit_json(changed=changed, reason=_sanitize_diagnostic(reason))

    if installed_matches:
        finish_verified_install(False, "newest release %s already installed" % latest_tag)
        return

    if latest_tag and not digest:
        module.warn(
            "%s release %s publishes no digest for its asset; installing unverified"
            % (module.params["gh_repo"], latest_tag)
        )
        if present and not module.params["force"]:
            try:
                apk_digest = _sha256_of(apk, require_private=False)
            except (OSError, ValueError) as exc:
                module.fail_json(msg="cannot hash downloaded APK: %s" % _sanitize_diagnostic(str(exc)))
                return
            if installed_sha256(safe_run, device, package) == apk_digest:
                module.exit_json(changed=False, reason="newest release %s already installed" % latest_tag)
                return

    if module.params["resign"]:
        resign_apk(module, apk)

    user = module.params.get("install_user", "0")
    # This ansible-core's AnsibleModule.run_command() has no timeout param at
    # all, so `adb install` can hang indefinitely — confirmed live: a stuck
    # install (likely an on-device confirmation dialog nobody was there to
    # tap) blocked a deploy for 90+ minutes with no error. Wrap with the
    # coreutils timeout(1) binary via the shared run_command_with_timeout()
    # helper (same mechanism used fleet-wide for #59). Unlike other callers
    # of that helper, require the binary up front (required=True) rather than
    # silently degrading to unbounded — this call site is the one that
    # actually caused the incident, so a missing timeout(1) should fail loudly
    # here instead of quietly reintroducing the hang risk.
    module.get_bin_path("timeout", required=True)
    install_timeout = module.params["install_timeout"]

    if module.params["detached_install"]:
        reason = install_detached(module, device, package, apk, user, install_timeout)
        finish_verified_install(True, reason)
        return

    # Clean reinstall: uninstall before install so the installer re-extracts
    # native libs. Fire OS 8 does not re-extract libs on an in-place upgrade
    # (`adb install -r`), which leaves e.g. shizuku_server unable to load
    # librish.so from the extracted lib dir; a fresh install always extracts.
    # Only runs when we are actually installing (the already-installed
    # idempotency check above has already returned), so steady-state deploys
    # with an unchanged version never uninstall.
    if module.params["clean"] and present:
        guard_pinned_uninstall(module, device, package, candidate_code)
        sys.stderr.write("🚨📱🚨 USING — %s — clean uninstall before reinstall — ~3 min\n" % device)
        clean_uninstall_rc, clean_uninstall_out, clean_uninstall_err = run_command_with_timeout(
            safe_run,
            ["adb", "-s", device, "uninstall", package],
            timeout=install_timeout,
            get_bin_path_fn=module.get_bin_path,
        )
        sys.stderr.write("🟢📱🟢 FREE — %s — clean uninstall complete\n" % device)
        if clean_uninstall_rc != 0 or "Success" not in normalize_adb_output(clean_uninstall_out):
            module.fail_json(
                msg="adb uninstall failed during clean reinstall: %s"
                % _sanitize_diagnostic(normalize_adb_output(clean_uninstall_out + "\n" + clean_uninstall_err))
            )
            return

    cmd = ["adb", "-s", device, "install", "-r", "--user", user]
    if module.params["installer"]:
        cmd += ["-i", module.params["installer"]]
    cmd += module.params["extra_args"]
    cmd.append(apk)

    # Disable the Play Protect adb-install scan for the duration of the
    # install (it otherwise blocks sideloads with an on-device dialog), and
    # restore whatever was set before — including on failure. fail_json
    # raises SystemExit, so the finally block covers every exit path.
    verifier_before = read_verifier_settings(safe_run, device)
    write_verifier_settings(safe_run, device, {key: "0" for key in verifier_before})
    try:
        sys.stderr.write("🚨📱🚨 USING — %s — install %s — ~3 min\n" % (device, package))
        rc, out, err = run_command_with_timeout(
            safe_run, cmd, timeout=install_timeout, get_bin_path_fn=module.get_bin_path
        )
        sys.stderr.write("🟢📱🟢 FREE — %s — install complete\n" % device)
        ok, reason = parse_install_result(out + "\n" + err)
        reason = _sanitize_diagnostic(reason)
        if (
            present
            and not module.params["clean"]
            and module.params["clean_on_incompatible"]
            and (rc != 0 or not ok)
            and incompatible_install_failure(reason)
        ):
            guard_pinned_uninstall(module, device, package, candidate_code)
            module.warn("clean fallback: uninstalling %s (application data will be lost) after %s" % (package, reason))
            sys.stderr.write("🚨📱🚨 USING — %s — clean fallback uninstall+reinstall — ~3 min\n" % device)
            uninstall_rc, uninstall_out, uninstall_err = run_command_with_timeout(
                safe_run,
                ["adb", "-s", device, "uninstall", package],
                timeout=install_timeout,
                get_bin_path_fn=module.get_bin_path,
            )
            if uninstall_rc != 0 or "Success" not in normalize_adb_output(uninstall_out):
                sys.stderr.write("🟢📱🟢 FREE — %s — clean fallback uninstall+reinstall complete\n" % device)
                module.fail_json(
                    msg="adb install failed (%s); clean fallback uninstall failed: %s"
                    % (reason, _sanitize_diagnostic(normalize_adb_output(uninstall_out + "\n" + uninstall_err)))
                )
                return
            rc, out, err = run_command_with_timeout(
                safe_run, cmd, timeout=install_timeout, get_bin_path_fn=module.get_bin_path
            )
            sys.stderr.write("🟢📱🟢 FREE — %s — clean fallback uninstall+reinstall complete\n" % device)
            ok, retry_reason = parse_install_result(out + "\n" + err)
            reason = "%s (clean fallback after %s)" % (_sanitize_diagnostic(retry_reason), reason)
    finally:
        write_verifier_settings(safe_run, device, verifier_before)

    if rc == 124:
        module.fail_json(
            msg="adb install timed out after %ss (device may be showing an install confirmation dialog)"
            % install_timeout
        )
        return
    if rc != 0 or not ok:
        fail_install(module, package, reason)
        return

    if module.params["work_profile"]:
        wp_cmd = [
            "adb",
            "-s",
            device,
            "install",
            "-r",
            "--user",
            module.params["work_profile_user"],
            apk,
        ]
        sys.stderr.write("🚨📱🚨 USING — %s — work profile install %s — ~3 min\n" % (device, package))
        rc2, out2, err2 = run_command_with_timeout(
            safe_run, wp_cmd, timeout=install_timeout, get_bin_path_fn=module.get_bin_path
        )
        sys.stderr.write("🟢📱🟢 FREE — %s — work profile install complete\n" % device)
        profile_ok, profile_reason = parse_install_result(out2 + "\n" + err2)
        if rc2 == 0 and profile_ok:
            reason += " (also installed for user %s)" % module.params["work_profile_user"]
        elif rc2 == 124:
            remember_after_install = False
            module.warn(
                "work profile install timed out after %ss (device may be showing an install confirmation "
                "dialog) — app may not be available in work profile" % install_timeout
            )
        else:
            remember_after_install = False
            module.warn("work profile install failed (rc=%d): %s" % (rc2, _sanitize_diagnostic(profile_reason)))

    finish_verified_install(True, reason)


if __name__ == "__main__":
    main()
