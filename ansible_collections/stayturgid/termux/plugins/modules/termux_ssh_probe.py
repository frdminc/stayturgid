#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_ssh_probe
short_description: Banner and key-exchange probe of a Termux sshd from the control node
description:
  - >-
    Connects to the phone's sshd, reads the identification banner, sends one and
    checks that the server's first packet is SSH_MSG_KEXINIT. No authentication.
  - >-
    Catches what C(sshd -t), C(sv status) and an open port cannot: a listener that
    resets every login (C(kex_exchange_identification: Connection reset by peer)),
    for example a stale listener after an C(openssh) package upgrade.
  - Runs on the control node; use with C(delegate_to: localhost).
options:
  host:
    description: Address or name to probe.
    type: str
    required: true
  port:
    description: sshd port.
    type: int
    default: 8022
  timeout:
    description: Seconds for each connect and read.
    type: float
    default: 8.0
  retries:
    description: Attempts before failing (a fresh sshd needs a moment).
    type: int
    default: 1
  delay:
    description: Seconds between attempts.
    type: float
    default: 3.0
"""

EXAMPLES = r"""
- name: A login must reach key exchange after the role
  stayturgid.termux.termux_ssh_probe:
    host: "{{ ansible_host | default(inventory_hostname) }}"
    port: "{{ ansible_port | default(8022) }}"
    retries: 5
  delegate_to: localhost
"""

RETURN = r"""
banner:
  description: The server identification string.
  type: str
attempts:
  description: Attempts used.
  type: int
"""

import ipaddress
import math
import re
import unicodedata
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.termux.plugins.module_utils.ssh_probe import ProbeError, probe

_MIN_PORT = 1
_MAX_PORT = 65535
_MAX_HOST_LEN = 253
_MAX_TIMEOUT = 300.0
_MAX_DELAY = 300.0
_MAX_RETRIES = 100
_DEADLINE_FACTOR_EST = 4.0  # connect timeout + ssh_probe DEADLINE_FACTOR (3)
_MAX_TOTAL_SECONDS = 900.0
_MAX_DIAGNOSTIC_CHARS = 2048
_MAX_BANNER_CHARS = 255

_FORBIDDEN_UCATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_FORBIDDEN_HOST_CHARS = frozenset("@/\\?#;[] \t\r\n'\"`$!&*()=<>{}|,~^+")
_IPV6_ZONE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9A-Fa-f]+|[0-9]+)\Z")


# --- Diagnostic sanitizer (delegated to stayturgid.android_common.diag_redact) ---


def _format_diagnostic(text: Any, limit: int = _MAX_DIAGNOSTIC_CHARS) -> str:
    """Delegate sanitization and [REDACTED]-safe truncation to shared diag_redact."""
    return _shared_sanitize_diagnostic(text, max_len=limit, single_line=True)


def _safe_exc_text(exc: BaseException) -> str:
    try:
        raw = str(exc)
    except Exception:
        raw = type(exc).__name__
    return _format_diagnostic(raw)


# --- Input validation ---


def _validate_host(raw_host: Any) -> str:
    if not isinstance(raw_host, str):
        raise ValueError("host must be a string")
    if not raw_host or len(raw_host) > _MAX_HOST_LEN:
        raise ValueError("host length must be between 1 and %d" % _MAX_HOST_LEN)
    for ch in raw_host:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch.isspace() or ch in _FORBIDDEN_HOST_CHARS:
            raise ValueError("host contains disallowed character")
        if code > 0x7F and unicodedata.category(ch) in _FORBIDDEN_UCATS:
            raise ValueError("host contains disallowed control character")
    if raw_host.startswith("-"):
        raise ValueError("host must not start with '-'")
    if ":" in raw_host:
        addr_part, sep, zone = raw_host.partition("%")
        if sep:
            if not zone or "%" in zone or _IPV6_ZONE_RE.match(zone) is None:
                raise ValueError("invalid IPv6 zone identifier")
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError:
            raise ValueError("invalid IPv6 host address") from None
        return raw_host
    if "%" in raw_host:
        raise ValueError("host contains disallowed '%'")
    try:
        ipaddress.IPv4Address(raw_host)
        return raw_host
    except ValueError:
        pass
    trimmed = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not trimmed:
        raise ValueError("host must not be empty")
    labels = trimmed.split(".")
    for label in labels:
        if _HOSTNAME_LABEL_RE.match(label) is None:
            raise ValueError("invalid hostname label")
    if _NUMERIC_LABEL_RE.match(labels[-1]) is not None:
        raise ValueError("numeric non-canonical IPv4 host rejected")
    return raw_host


def _validate_int_range(name: str, value: Any, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % name)
    if value < low or value > high:
        raise ValueError("%s must be between %d and %d" % (name, low, high))
    return value


def _validate_float_range(name: str, value: Any, low: float, high: float, strict_low: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("%s must be a number" % name)
    try:
        num = float(value)
    except (ValueError, OverflowError):
        raise ValueError("%s is out of range" % name) from None
    if not math.isfinite(num):
        raise ValueError("%s must be finite" % name)
    if (num <= low if strict_low else num < low) or num > high:
        cmp_op = ">" if strict_low else ">="
        raise ValueError("%s must be %s %g and <= %g" % (name, cmp_op, low, high))
    return num


def _validate_params(params: Any) -> tuple[str, int, float, int, float]:
    if not isinstance(params, dict):
        raise ValueError("module parameters must be a mapping")
    host = _validate_host(params.get("host"))
    port = _validate_int_range("port", params.get("port"), _MIN_PORT, _MAX_PORT)
    timeout = _validate_float_range("timeout", params.get("timeout"), 0.0, _MAX_TIMEOUT, strict_low=True)
    retries = _validate_int_range("retries", params.get("retries"), 1, _MAX_RETRIES)
    delay = _validate_float_range("delay", params.get("delay"), 0.0, _MAX_DELAY, strict_low=False)
    total_est = retries * (timeout * _DEADLINE_FACTOR_EST + delay)
    if not math.isfinite(total_est) or total_est > _MAX_TOTAL_SECONDS:
        raise ValueError("estimated total probe duration exceeds %g seconds" % _MAX_TOTAL_SECONDS)
    return host, port, timeout, retries, delay


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            host=dict(type="str", required=True),
            port=dict(type="int", default=8022),
            timeout=dict(type="float", default=8.0),
            retries=dict(type="int", default=1),
            delay=dict(type="float", default=3.0),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)
    # This module performs a direct TCP socket handshake via ssh_probe.probe and
    # never invokes module.run_command or any subprocess.
    try:
        host, port, timeout, retries, delay = _validate_params(module.params)
    except ValueError as exc:
        module.fail_json(msg=_safe_exc_text(exc), changed=False)
        return
    # A read-only network probe: it runs in check mode too.
    try:
        outcome = probe(
            host,
            port,
            timeout=timeout,
            retries=retries,
            delay=delay,
        )
    except (ProbeError, OSError, ValueError, TypeError, OverflowError) as exc:
        module.fail_json(msg=_safe_exc_text(exc), changed=False)
        return
    if not isinstance(outcome, (tuple, list)) or len(outcome) != 2:
        module.fail_json(msg="probe returned unexpected result shape", changed=False)
        return
    raw_banner, raw_attempts = outcome
    if not isinstance(raw_banner, str):
        module.fail_json(msg="probe returned invalid banner type", changed=False)
        return
    if (
        isinstance(raw_attempts, bool)
        or not isinstance(raw_attempts, int)
        or raw_attempts < 1
        or raw_attempts > retries
    ):
        module.fail_json(msg="probe returned invalid attempt count", changed=False)
        return
    banner = _format_diagnostic(raw_banner, limit=_MAX_BANNER_CHARS)
    module.exit_json(changed=False, banner=banner, attempts=raw_attempts)


if __name__ == "__main__":
    main()
