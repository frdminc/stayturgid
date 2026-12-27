#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_intent
short_description: Fire an Android intent via adb shell am start
description:
  - Thin wrapper over C(adb shell am start) with structured parameters.
  - When C(component) is set and the explicit start fails (activity renamed
    across app versions), optionally falls back to an implicit intent so the
    system chooser can still resolve it.
  - Intents are fire-and-forget; the module reports C(changed=true) whenever
    an intent was sent (set C(changed=false) in the task via C(changed_when)
    if you treat it as a query).
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
  action:
    description: Intent action (e.g. C(android.intent.action.VIEW)).
    type: str
    default: android.intent.action.VIEW
  data:
    description: Intent data URI (e.g. C(fdroidrepos://...), C(market://...)).
    type: str
  mime_type:
    description: Intent MIME type (C(-t)).
    type: str
  component:
    description: Explicit component (C(-n pkg/Activity)).
    type: str
  fallback_implicit:
    description: Retry without C(component) when the explicit start fails.
    type: bool
    default: true
  extras:
    description: Extras. A YAML boolean is sent as C(--ez key value), anything else as a string (C(--es key value)).
    type: dict
    default: {}
"""

EXAMPLES = r"""
- name: Push F-Droid repo to Neo Store
  stayturgid.android_common.android_intent:
    device: "{{ adb_target }}"
    data: "fdroidrepos://apt.izzysoft.de/fdroid/repo?fingerprint=3BF0..."
    component: com.machiav3lli.fdroid/.NeoActivity
  delegate_to: localhost
  changed_when: false
"""

RETURN = r"""
used_component:
  description: Whether the explicit component start succeeded (false = implicit fallback).
  type: bool
output:
  description: am start output.
  type: str
"""

import math
import re
import shlex
import unicodedata

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    adb_shell,
    normalize_adb_output,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    REDACTED as _REDACTED,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

MAX_OUTPUT_CHARS = 16384
MAX_TIMEOUT_SECONDS = 300
MAX_DEVICE_LEN = 256
MAX_ACTION_LEN = 256
MAX_DATA_LEN = 4096
MAX_MIME_LEN = 256
MAX_COMPONENT_LEN = 512
MAX_EXTRAS_COUNT = 128
MAX_EXTRA_KEY_LEN = 256
MAX_EXTRA_VALUE_LEN = 4096
MAX_EXTRA_INT_BIT_LENGTH = 213

_DEVICE_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:()\[\] -]{0,255}$")
_ACTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,15}:")
_DATA_FORBIDDEN_CHARS = frozenset("`'$\\\"<>|{}^")
_MIME_RE = re.compile(
    r"^[A-Za-z0-9*][A-Za-z0-9._+-]{0,126}/[A-Za-z0-9*][A-Za-z0-9._+-]{0,126}"
    r"(?:;[A-Za-z0-9._-]+=[A-Za-z0-9._-]+)*$"
)
# Each dot-separated segment uses a character class disjoint from literal '.', so matching is linear (no ReDoS).
# "$" is allowed only in activity class segments (e.g. ".Settings$WifiSettingsActivity", ".sub.Inner$Activity").
_COMPONENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*/\.?[A-Za-z0-9_$]+(?:\.[A-Za-z0-9_$]+)*$")
# A leading ":" is allowed for Android settings extras such as ":settings:show_fragment".
_EXTRA_KEY_RE = re.compile(r"^[A-Za-z0-9_:][A-Za-z0-9_.:-]{0,255}$")
_NEG_DECIMAL_RE = re.compile(r"^-(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")

_UNSAFE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))


def _coerce_text(value):
    if value is None:
        return ""
    if type(value) is str:
        return value
    if type(value) is bytes:
        return value.decode("utf-8", errors="replace")
    return str(value)


def _has_unsafe_char(text):
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            return True
    return False


def _validate_exact_str(value, name, max_len, allow_empty=False):
    if type(value) is not str:
        raise ValueError("%s must be a string" % name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length of %d" % (name, max_len))
    if _has_unsafe_char(value):
        raise ValueError("%s contains disallowed control or invisible characters" % name)
    if not allow_empty and not value:
        raise ValueError("%s must not be empty" % name)
    return value


def _validate_device(device):
    device = _validate_exact_str(device, "device", MAX_DEVICE_LEN)
    if device != device.strip():
        raise ValueError("device must not have leading or trailing whitespace")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in device:
        raise ValueError("device must not contain '..'")
    if not _DEVICE_RE.fullmatch(device):
        raise ValueError("device contains disallowed characters")
    return device


def _validate_action(action):
    action = _validate_exact_str(action, "action", MAX_ACTION_LEN)
    if action.startswith("-"):
        raise ValueError("action must not start with '-'")
    if not _ACTION_RE.fullmatch(action):
        raise ValueError("action contains disallowed characters")
    return action


def _validate_data(data):
    if data is None:
        return None
    data = _validate_exact_str(data, "data", MAX_DATA_LEN, allow_empty=True)
    if data == "":
        return None
    if data != data.strip() or any(ch.isspace() for ch in data):
        raise ValueError("data must not contain whitespace")
    if data.startswith("-"):
        raise ValueError("data must not start with '-'")
    if any(ch in _DATA_FORBIDDEN_CHARS for ch in data):
        raise ValueError("data contains disallowed shell or quote characters")
    if not _URI_SCHEME_RE.match(data):
        raise ValueError("data must start with a valid URI scheme")
    return data


def _validate_mime_type(mime_type):
    if mime_type is None:
        return None
    mime_type = _validate_exact_str(mime_type, "mime_type", MAX_MIME_LEN, allow_empty=True)
    if mime_type == "":
        return None
    if mime_type.startswith("-"):
        raise ValueError("mime_type must not start with '-'")
    if not _MIME_RE.fullmatch(mime_type):
        raise ValueError("mime_type is invalid")
    return mime_type


def _validate_component(component):
    if component is None:
        return None
    component = _validate_exact_str(component, "component", MAX_COMPONENT_LEN, allow_empty=True)
    if component == "":
        return None
    if component.startswith("-"):
        raise ValueError("component must not start with '-'")
    if ".." in component:
        raise ValueError("component must not contain '..'")
    if not _COMPONENT_RE.fullmatch(component):
        raise ValueError("component must be in pkg/Activity format")
    return component


def _validate_extras(extras):
    if extras is None:
        return {}
    if type(extras) is not dict:
        raise ValueError("extras must be a dict")
    if len(extras) > MAX_EXTRAS_COUNT:
        raise ValueError("extras exceeds maximum entry count of %d" % MAX_EXTRAS_COUNT)
    validated = {}
    for key, value in extras.items():
        key = _validate_exact_str(key, "extras key", MAX_EXTRA_KEY_LEN)
        if key.startswith("-"):
            raise ValueError("extras key must not start with '-'")
        if not _EXTRA_KEY_RE.fullmatch(key):
            raise ValueError("extras key contains disallowed characters")
        if type(value) is bool:
            validated[key] = value
        elif type(value) is int:
            if abs(value).bit_length() > MAX_EXTRA_INT_BIT_LENGTH:
                raise ValueError("extras int value exceeds safe digit limit")
            validated[key] = value
        elif type(value) is float:
            if not math.isfinite(value):
                raise ValueError("extras float value must be finite")
            validated[key] = value
        elif type(value) is str:
            value = _validate_exact_str(value, "extras value", MAX_EXTRA_VALUE_LEN, allow_empty=True)
            if value.startswith("-") and not _NEG_DECIMAL_RE.fullmatch(value):
                raise ValueError("extras string value must not start with '-'")
            validated[key] = value
        else:
            raise ValueError("extras value must be bool, int, float, or str")
    return validated


def _validate_bool(value, name):
    if type(value) is not bool:
        raise ValueError("%s must be a bool" % name)
    return value


def _validate_timeout(timeout):
    if type(timeout) is int:
        if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout must be between 1 and %d seconds" % MAX_TIMEOUT_SECONDS)
        return timeout
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout must be a finite number between 0 and %d seconds" % MAX_TIMEOUT_SECONDS)
        return timeout
    raise ValueError("timeout must be an int or float")


def sanitize_output(text):
    """Delegate diagnostic sanitization and secret redaction to shared ``diag_redact``."""
    return _shared_sanitize_diagnostic(text, max_len=None, single_line=False)


def truncate_sanitized_output(text, max_chars=MAX_OUTPUT_CHARS):
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    suffix = "\n...[truncated]"
    cut = max_chars if max_chars <= len(suffix) else max_chars - len(suffix)
    rlen = len(_REDACTED)
    idx = text.find(_REDACTED, max(0, cut - rlen + 1), min(len(text), cut + rlen - 1))
    if idx != -1 and idx < cut < idx + rlen:
        cut = idx
    if max_chars <= len(suffix):
        return text[:cut]
    return text[:cut].rstrip() + suffix


def _coercing_run_command(run_command):
    def wrapped(cmd, *args, **kwargs):
        rc, out, err = run_command(cmd, *args, **kwargs)
        return rc, _coerce_text(out), _coerce_text(err)

    return wrapped


def _run_adb_connect(run_command, device, timeout=DEFAULT_FAST_TIMEOUT):
    return adb_connect(_coercing_run_command(run_command), _validate_device(device), timeout=_validate_timeout(timeout))


def _run_adb_shell(run_command, device, shell_cmd, timeout=DEFAULT_FAST_TIMEOUT):
    return adb_shell(
        _coercing_run_command(run_command), _validate_device(device), shell_cmd, timeout=_validate_timeout(timeout)
    )


def build_am_start(action, data, mime_type, component, extras):
    action = _validate_action(action)
    data = _validate_data(data)
    mime_type = _validate_mime_type(mime_type)
    component = _validate_component(component)
    extras = _validate_extras(extras)

    parts = ["am", "start", "-a", shlex.quote(action)]
    if data:
        parts += ["-d", shlex.quote(data)]
    if mime_type:
        parts += ["-t", shlex.quote(mime_type)]
    if component:
        parts += ["-n", shlex.quote(component)]
    for key, value in sorted(extras.items()):
        if type(value) is bool:
            # A receiver calling getBooleanExtra() reads a string extra as false.
            parts += ["--ez", shlex.quote(key), "true" if value else "false"]
        else:
            parts += ["--es", shlex.quote(key), shlex.quote(str(value))]
    return " ".join(parts)


def am_start_failed(rc, output):
    if type(rc) is not int or rc != 0:
        return True
    if output is not None and type(output) not in (str, bytes):
        return True
    text = _coerce_text(output).lower()
    return "error" in text or "exception" in text or "does not exist" in text


def _format_adb_output(out, err):
    combined = _coerce_text(out) + "\n" + _coerce_text(err)
    return normalize_adb_output(sanitize_output(combined))


def main():
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
            action=dict(type="str", default="android.intent.action.VIEW"),
            data=dict(type="str"),
            mime_type=dict(type="str"),
            component=dict(type="str"),
            fallback_implicit=dict(type="bool", default=True),
            extras=dict(type="dict", default={}),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        connect = _validate_bool(module.params["connect"], "connect")
        fallback_implicit = _validate_bool(module.params["fallback_implicit"], "fallback_implicit")
        action = module.params["action"]
        data = module.params["data"]
        mime_type = module.params["mime_type"]
        component = _validate_component(module.params["component"])
        cmd = build_am_start(action, data, mime_type, component, module.params["extras"])
    except ValueError as exc:
        module.fail_json(
            msg="invalid android_intent parameter: %s" % truncate_sanitized_output(sanitize_output(str(exc)))
        )
        return

    if module.check_mode:
        module.exit_json(changed=True, used_component=bool(component))
        return

    try:
        if connect:
            _run_adb_connect(module.run_command, device, timeout=DEFAULT_FAST_TIMEOUT)

        rc, out, err = _run_adb_shell(module.run_command, device, cmd, timeout=DEFAULT_FAST_TIMEOUT)
        output = _format_adb_output(out, err)
        used_component = bool(component)

        if am_start_failed(rc, output) and component and fallback_implicit:
            cmd = build_am_start(action, data, mime_type, None, module.params["extras"])
            rc, out, err = _run_adb_shell(module.run_command, device, cmd, timeout=DEFAULT_FAST_TIMEOUT)
            output = _format_adb_output(out, err)
            used_component = False
    except (OSError, ValueError, TypeError) as exc:
        module.fail_json(msg="am start failed: %s" % truncate_sanitized_output(sanitize_output(str(exc))))
        return

    failed = am_start_failed(rc, output)
    output = truncate_sanitized_output(output)
    if failed:
        module.fail_json(msg="am start failed: %s" % output)
        return

    module.exit_json(changed=True, used_component=used_component, output=output)


if __name__ == "__main__":
    main()
