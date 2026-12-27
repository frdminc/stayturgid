# -*- coding: utf-8 -*-
"""Banner + key-exchange probe of an sshd from the control node.

`sshd -t`, `sv status` and an open port all pass on a listener that resets every
login (p7a, 2026-11-21: stale listener after an openssh upgrade). Only a handshake
shows it. This reads the server's identification string, sends ours, then reads the
server's first binary packet and checks it is SSH_MSG_KEXINIT (20): that proves the
per-connection `sshd-session` started, parsed its host keys and began key exchange.
No keys, no authentication, nothing sent beyond our banner.

A reset before the banner is what the ssh client reports as
`kex_exchange_identification: Connection reset by peer`; the failure text names it.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import ipaddress
import math
import re
import socket
import time
import unicodedata

from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)

CLIENT_BANNER = b"SSH-2.0-stayturgid-probe\r\n"
SSH_MSG_KEXINIT = 20
MAX_BANNER = 255
DEADLINE_FACTOR = 3  # one attempt may use at most this many timeouts in total
MAX_PACKET = 35000  # RFC 4253 section 6.1 minimum every implementation must accept

MIN_PORT = 1
MAX_PORT = 65535
MAX_HOST_LEN = 253
MAX_TIMEOUT = 300.0
MAX_DELAY = 300.0
MAX_RETRIES = 100
MAX_BANNER_SNIPPET = 40
MAX_DIAG_ERR_LEN = 512

_DISALLOWED_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_IPV6_ZONE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9A-Fa-f]+|[0-9]+)\Z")


class ProbeError(Exception):
    """The handshake failed; ``str()`` is the operator-facing reason."""

    def __init__(self, message):
        super(ProbeError, self).__init__(_sanitize_diag(message))


# --- Diagnostic sanitizer (delegated to stayturgid.android_common.diag_redact) ---


def _sanitize_diag(text, max_len=None):
    """Delegate untrusted diagnostic sanitization to shared ``diag_redact``."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _banner_snippet(banner):
    decoded = banner.decode("utf-8", errors="replace")
    return _sanitize_diag(decoded, max_len=MAX_BANNER_SNIPPET)


# --- Input validation ---


def _has_disallowed_chars(value):
    if value.isascii():
        return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    return any(unicodedata.category(ch) in _DISALLOWED_UNICODE_CATS for ch in value)


def _validate_host(host):
    if type(host) is not str:
        raise ProbeError("invalid host: expected exact str")
    max_allowed = MAX_HOST_LEN + 1 if host.endswith(".") else MAX_HOST_LEN
    if not host or len(host) > max_allowed:
        raise ProbeError("invalid host: length must be 1..%d" % MAX_HOST_LEN)
    if _has_disallowed_chars(host) or any(ch.isspace() for ch in host):
        raise ProbeError("invalid host: contains control characters or whitespace")
    if host.startswith("-"):
        raise ProbeError("invalid host: must not start with '-'")
    if ".." in host:
        raise ProbeError("invalid host: must not contain '..'")
    if ":" in host:
        if len(host) > MAX_HOST_LEN:
            raise ProbeError("invalid host: length must be 1..%d" % MAX_HOST_LEN)
        if host.count("%") > 1:
            raise ProbeError("invalid host: invalid IPv6 zone identifier")
        addr_part, sep, zone = host.partition("%")
        if not addr_part or not all(ch in "0123456789abcdefABCDEF:." for ch in addr_part):
            raise ProbeError("invalid host: malformed IPv6 address")
        if sep and not _IPV6_ZONE_RE.match(zone):
            raise ProbeError("invalid host: invalid IPv6 zone identifier")
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError:
            raise ProbeError("invalid host: malformed IPv6 address") from None
        return host
    if "%" in host:
        raise ProbeError("invalid host: unexpected '%' in hostname")
    try:
        ipv4 = ipaddress.IPv4Address(host)
    except ValueError:
        ipv4 = None
    if ipv4 is not None:
        if str(ipv4) != host:
            raise ProbeError("invalid host: non-canonical IPv4 address")
        return host
    stripped = host[:-1] if host.endswith(".") else host
    if not stripped or len(stripped) > MAX_HOST_LEN:
        raise ProbeError("invalid host: malformed hostname")
    labels = stripped.split(".")
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ProbeError("invalid host: malformed hostname")
    if all(_NUMERIC_LABEL_RE.match(label) for label in labels):
        raise ProbeError("invalid host: non-canonical numeric address")
    return host


def _validate_port(port):
    if type(port) is not int or not (MIN_PORT <= port <= MAX_PORT):
        raise ProbeError("invalid port: expected exact int in %d..%d" % (MIN_PORT, MAX_PORT))
    return port


def _validate_bounded_number(value, name, lower, upper, strict_lower):
    if type(value) is not int and type(value) is not float:
        raise ProbeError("invalid %s: expected exact int or float" % name)
    try:
        num = float(value)
    except OverflowError:
        raise ProbeError("invalid %s: must be finite" % name) from None
    if not math.isfinite(num):
        raise ProbeError("invalid %s: must be finite" % name)
    if (num <= lower if strict_lower else num < lower) or num > upper:
        op = ">" if strict_lower else ">="
        raise ProbeError("invalid %s: must be %s %s and <= %s" % (name, op, lower, upper))
    return num


def _validate_retries(retries):
    if type(retries) is not int or not (1 <= retries <= MAX_RETRIES):
        raise ProbeError("invalid retries: expected exact int in 1..%d" % MAX_RETRIES)
    return retries


def _validate_sleep(sleep):
    if not callable(sleep):
        raise ProbeError("invalid sleep: expected callable")
    return sleep


# --- Socket framing and handshake probe ---


def _remaining(deadline, host, port):
    left = deadline - time.monotonic()
    if left <= 0:
        raise ProbeError("handshake with %s:%s did not finish in time" % (host, port))
    return left


def _read_exact(sock, count, deadline, host, port):
    if type(count) is not int or not (1 <= count <= MAX_PACKET):
        raise ProbeError("invalid read length requested for %s:%s" % (host, port))
    data = bytearray()
    while len(data) < count:
        sock.settimeout(_remaining(deadline, host, port))
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ProbeError("connection closed after %d of %d bytes" % (len(data), count))
        data.extend(chunk)
    return bytes(data)


def _read_banner(sock, deadline, host, port):
    """Bytes up to and including the first newline, at most MAX_BANNER, within the deadline.

    Reads one byte at a time so pipelined bytes belonging to SSH_MSG_KEXINIT stay in the socket.
    """
    data = bytearray()
    while len(data) < MAX_BANNER:
        sock.settimeout(_remaining(deadline, host, port))
        chunk = sock.recv(1)
        if not chunk:
            break
        data.extend(chunk)
        if chunk == b"\n":
            break
    return bytes(data)


def _printable(raw):
    """Only printable ASCII, so a hostile banner cannot put terminal escapes in logs."""
    return "".join(chr(b) for b in raw if 0x20 <= b < 0x7F)


def probe_once(host, port, timeout):
    """One handshake; returns the server's identification string or raises ProbeError."""
    host = _validate_host(host)
    port = _validate_port(port)
    timeout_s = _validate_bounded_number(timeout, "timeout", 0.0, MAX_TIMEOUT, strict_lower=True)
    try:
        sock = socket.create_connection((host, port), timeout=timeout_s)
    except ConnectionResetError:
        raise ProbeError(
            "kex_exchange_identification: connection reset or closed before the ssh banner on %s:%s "
            "(a stale sshd listener after a package upgrade does this; restart it)" % (host, port)
        ) from None
    except (OSError, ValueError, OverflowError, UnicodeError) as exc:
        detail = _sanitize_diag(exc, max_len=MAX_DIAG_ERR_LEN)
        raise ProbeError("cannot connect to %s:%s: %s" % (host, port, detail)) from None
    try:
        deadline = time.monotonic() + timeout_s * DEADLINE_FACTOR
        try:
            banner = _read_banner(sock, deadline, host, port)
        except ConnectionResetError:
            banner = b""
            reset = True
        except OSError as exc:
            detail = _sanitize_diag(exc, max_len=MAX_DIAG_ERR_LEN)
            raise ProbeError("no ssh banner from %s:%s: %s" % (host, port, detail)) from None
        else:
            reset = False
        if not banner.startswith(b"SSH-"):
            if reset or not banner:
                raise ProbeError(
                    "kex_exchange_identification: connection reset or closed before the ssh banner on %s:%s "
                    "(a stale sshd listener after a package upgrade does this; restart it)" % (host, port)
                )
            raise ProbeError("not an ssh server on %s:%s: first line %r" % (host, port, _banner_snippet(banner)))
        if b"\n" not in banner:
            raise ProbeError(
                "incomplete or oversized ssh banner from %s:%s: %r" % (host, port, _banner_snippet(banner))
            )
        banner_line = banner[:-1]
        if banner_line.endswith(b"\r"):
            banner_line = banner_line[:-1]
        if b"\x00" in banner_line or b"\r" in banner_line:
            raise ProbeError("invalid ssh banner from %s:%s: %r" % (host, port, _banner_snippet(banner)))
        ident = _sanitize_diag(_printable(banner_line.strip()))
        try:
            sock.settimeout(_remaining(deadline, host, port))
            sock.sendall(CLIENT_BANNER)
            header = _read_exact(sock, 6, deadline, host, port)
        except ConnectionResetError:
            raise ProbeError(
                "connection reset after the banner (%s) before key exchange on %s:%s" % (ident, host, port)
            ) from None
        except (OSError, ProbeError) as exc:
            detail = _sanitize_diag(exc, max_len=MAX_DIAG_ERR_LEN)
            raise ProbeError("%s: no key exchange packet from %s:%s: %s" % (ident, host, port, detail)) from None
        length = int.from_bytes(header[:4], "big")
        padding_length = header[4]
        msg_type = header[5]
        if not (2 <= length <= MAX_PACKET) or padding_length > length - 2 or msg_type != SSH_MSG_KEXINIT:
            raise ProbeError(
                "%s: first packet from %s:%s is not SSH_MSG_KEXINIT (length %d, type %d)"
                % (ident, host, port, length, msg_type)
            )
        return ident
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe(host, port=8022, timeout=8.0, retries=1, delay=3.0, sleep=time.sleep):
    """Probe up to ``retries`` times; returns ``(ident, attempts)`` or raises ProbeError.

    The last error is raised. A fresh sshd needs a moment, so callers right after a
    restart pass retries > 1.
    """
    host = _validate_host(host)
    port = _validate_port(port)
    timeout_s = _validate_bounded_number(timeout, "timeout", 0.0, MAX_TIMEOUT, strict_lower=True)
    attempts = _validate_retries(retries)
    delay_s = _validate_bounded_number(delay, "delay", 0.0, MAX_DELAY, strict_lower=False)
    sleep_fn = _validate_sleep(sleep)
    last = None
    for attempt in range(1, attempts + 1):
        try:
            return probe_once(host, port, timeout_s), attempt
        except ProbeError as exc:
            last = exc
            if attempt < attempts:
                sleep_fn(delay_s)
    raise ProbeError("%s (after %d attempt%s)" % (last, attempts, "" if attempts == 1 else "s"))
