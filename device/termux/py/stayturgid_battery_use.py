#!/data/data/com.termux/files/usr/bin/python
"""Record this fleet's own battery use, so a later change can be compared.

The boot loop already logs whole-device percent (stayturgid_battery_alarm.py).
Percent mixes the screen, the radios, and every other app, so it cannot say
whether a change to our code helped. This sampler records the counters that
can: per-package CPU, wake locks, radio bytes, jobs, and estimated mAh, plus
the fuel-gauge charge counter as the device-wide ground truth.

What it deliberately does not do, from Android's own batterystats guidance
(developer.android.com/topic/performance/power/setup-battery-historian,
source.android.com/docs/core/power/batterystats, BatteryManager):

- It never passes ``--reset``. That flag is for a lab capture. On a phone
  someone is using, it wipes the since-charge window and the Settings
  battery history.
- It does not read ``BATTERY_PROPERTY_CURRENT_NOW`` itself, and it does not
  flip the sign. The AOSP contract is positive = current into the battery,
  negative = discharging, but some devices invert it (issuetracker 37131318)
  and Termux:API correctly refuses to "fix" that. ``charge_counter`` (remaining
  µAh) over a window is the ground truth; current is only a hint on the gauge.
- It does not dump batterystats on the 5-minute pass. A dump takes seconds
  and is itself a load. ``start_adb.py`` forks this process at
  ``PROC_INTERVAL_SEC``; a dump runs at ``UID_INTERVAL_SEC``.
- It does not take its own wake lock. The boot loop is already awake.

``--charged --checkin`` is the machine-readable since-last-charge report.
Its ``pwi`` lines are estimated mAh from the device power profile, which is
poorly calibrated on many non-Pixel phones, so the CPU, wake lock, and byte
counters are the numbers to trust when the mAh looks wrong. Counters are
cumulative inside one charge session and drop back when the device is
plugged in; a backwards step is recorded as ``window_reset`` rather than a
negative delta.

Tracked packages are the ones this fleet exempts from battery optimization
(control/lib/fleet_app_profiles.json), plus the debug agent application id.
A test locks that set to the profile file.

One JSON object per line in ``~/.stayturgid/logs/battery-use.jsonl`` (the
boot loop rotates it). ``v`` is 1. Times in the checkin rows are milliseconds
and byte counts are bytes, as batterystats publishes them. ``d_*`` is the
increase since the previous sample of that counter; it is omitted when the
since-charge window restarted. ``d_charge_uah`` is the change in remaining
capacity (negative while the battery is being used). ``procs`` is the busiest
processes of this UID, plus any CFEngine daemon (`cf-agent`, `cf-execd`,
`cf-serverd`, `cf-monitord`, `cf-promises`, `cf-hub`) even when it is idle.
The native agent is a different UID, so it is a batterystats package row
(`org.stayturgid.agent`), not a ``procs`` row. ``d_cpu_ticks`` sums every
process that stayed alive.
"""

import errno
import json
import math
import os
import pwd
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Mapping
from urllib.parse import unquote

PROC_INTERVAL_SEC = 1800
UID_INTERVAL_SEC = 6 * 3600
UID_RETRY_SEC = 1800
DUMP_TIMEOUT_SEC = 15
MAX_DUMP_BYTES = 8 * 1024 * 1024
MAX_ERR_BYTES = 4096
MAX_ERR_READ_BYTES = 256 * 1024
MAX_COMBINED_BYTES = MAX_DUMP_BYTES + MAX_ERR_BYTES
MAX_STATE_BYTES = 2 * 1024 * 1024
MAX_STATUS_BYTES = 256 * 1024
MAX_ENV_BYTES = 64 * 1024
MAX_PROC_FILE_BYTES = 64 * 1024
MAX_BOOT_ID_BYTES = 4096
MAX_LOG_ENTRY_BYTES = 1024 * 1024
MAX_LOG_FILE_BYTES = 32 * 1024 * 1024
MAX_PATH_BYTES = 4096
MAX_INTERVAL_SEC = 86400 * 365
MAX_DUMP_TIMEOUT_CMD_SEC = 300
MAX_RUNNER_TIMEOUT_SEC = 3600.0
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 20000
MAX_JSON_INT_DIGITS = 4300
MAX_JSON_NUMBER_CHARS = 4300
MAX_JSON_EXP_DIGITS = 4
MAX_COUNTER_ABS = 10**18
MAX_INT_STR_DIGITS = 18
MAX_FLOAT_STR_LEN = 64
MAX_PCT_ROUNDS = 4
MAX_SCRUB_DEPTH = 4
PROC_TOP_N = 30
CHILD_TOP_N = 8
# CFEngine shares the Termux UID. Keep its daemons in the sample when they
# are not already among the busiest processes.
CFENGINE_CMDS = frozenset({"cf-agent", "cf-execd", "cf-serverd", "cf-monitord", "cf-promises", "cf-hub"})
ENV_PROC_SEC = "STAYTURGID_BATTERY_USE_PROC_SEC"
ENV_UID_SEC = "STAYTURGID_BATTERY_USE_UID_SEC"
ENV_DUMP_TIMEOUT = "STAYTURGID_BATTERY_USE_DUMP_TIMEOUT_SEC"
SCHEMA_VERSION = 1

# Installed only for debug builds, so it is not in the fleet profile.
EXTRA_PACKAGES = frozenset({"org.stayturgid.agent.debug"})
TRACKED_PACKAGES = frozenset(
    {
        "com.tailscale.ipn",
        "com.termux",
        "com.termux.api",
        "com.termux.boot",
        "com.termux.styling",
        "com.termux.widget",
        "com.termux.window",
        "dev.imranr.obtainium",
        "moe.shizuku.privileged.api",
        "net.dinglisch.android.taskerm",
        "org.stayturgid.agent",
        "org.stayturgid.agent.debug",
    }
)

_GAUGE_KEYS = (
    "charge_counter",
    "current",
    "current_average",
    "energy",
    "temperature",
    "voltage",
)
_UID_LINE = re.compile(r"^Uid (u[0-9]+a[0-9]+):[ \t]*([0-9]+(?:\.[0-9]+)?)(?:[ \t]+\(([^)\r\n]+)\))?[ \t]*$")
_CAPACITY = re.compile(r"Capacity:[ \t]*([0-9]+(?:\.[0-9]+)?)")
_COMPUTED = re.compile(r"Computed drain:[ \t]*([0-9]+(?:\.[0-9]+)?)")
_ACTUAL = re.compile(r"actual drain:[ \t]*([^,\r\n]+)")
_STRICT_INT_RE = re.compile(r"^[+-]?[0-9]+$")
_STRICT_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,3})?$")
_ASCII_HEX_RE = re.compile(r"^[0-9a-fA-F]{4}$")
_HOST_CHARS_RE = re.compile(r"^[A-Za-z0-9.-]+$")
_IPV6_CHARS_RE = re.compile(r"^[0-9A-Fa-f:.]+$")
_PEM_LABEL_RE = re.compile(r"^[A-Za-z0-9 _-]+$")
_PEM_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_WORD_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_CTRL_OR_ESC_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_HARD_DELIM_RE = re.compile(r"[ \t\r\n\"'<>`{}|\\^]")
_HARD_DELIM_SPLIT_RE = re.compile(r"([ \t\r\n\"'<>`{}|\\^]+)")
_NON_25_PCT_RE = re.compile(r"%(?!25)[0-9a-fA-F]{2}")

_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_DIR_FSYNC_IGNORED_ERRNOS = frozenset(
    getattr(errno, name) for name in ("EINVAL", "EROFS", "ENOTSUP", "EOPNOTSUPP") if hasattr(errno, name)
)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC

_KNOWN_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "sftp",
        "ssh",
        "git",
        "git+ssh",
        "git+http",
        "git+https",
        "ws",
        "wss",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "rediss",
        "mongodb",
        "mongodb+srv",
        "amqp",
        "amqps",
        "ldap",
        "ldaps",
        "socks",
        "socks4",
        "socks4a",
        "socks5",
        "socks5h",
        "file",
        "smtp",
        "smtps",
        "imap",
        "imaps",
        "pop3",
        "pop3s",
        "jdbc:postgresql",
        "jdbc:mysql",
        "jdbc:mariadb",
    }
)
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_ESC_NF_INTERMEDIATES = frozenset((0x23, 0x25, 0x28, 0x29, 0x2A, 0x2B))
_STRING_INTRO_ESC = frozenset((0x5D, 0x50, 0x58, 0x5E, 0x5F))
_STRING_INTRO_C1 = frozenset((0x9D, 0x90, 0x98, 0x9E, 0x9F))
_JSON_ESCAPES = frozenset(('"', "\\", "/", "b", "f", "n", "r", "t"))

_SECRET_PARAM_TOKENS = frozenset(
    {
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "pw",
        "pass",
        "passphrase",
        "auth",
        "authorization",
        "bearer",
        "apikey",
        "key",
        "sig",
        "signature",
        "cred",
        "credential",
        "credentials",
        "session",
        "sessionid",
        "sessid",
        "sid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "csrf",
        "xsrf",
        "cookie",
        "jwt",
        "oauth",
        "hmac",
        "sas",
        "code",
        "cfid",
        "cftoken",
        "skoid",
        "sktid",
        "sks",
    }
)
_SECRET_PARAM_FLAT = frozenset(
    {
        "accesstoken",
        "accesskey",
        "accesskeyid",
        "idtoken",
        "refreshtoken",
        "authtoken",
        "authkey",
        "apitoken",
        "apikey",
        "apisecret",
        "xapikey",
        "clientsecret",
        "csrftoken",
        "xsrftoken",
        "sessiontoken",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "bearertoken",
        "privatekey",
        "secretkey",
        "signingkey",
        "webhooksecret",
        "personalaccesstoken",
        "privatetoken",
        "oauthtoken",
        "oauthtokensecret",
        "oauthsignature",
        "xamzsignature",
        "xamzsecuritytoken",
        "xamzcredential",
        "xgoogsignature",
        "xgoogcredential",
        "awsaccesskeyid",
        "awssecretaccesskey",
        "awssessiontoken",
        "proxyauthorization",
        "setcookie",
    }
)
_NESTED_URL_KEYS = frozenset(
    {
        "next",
        "redirect",
        "redirecturi",
        "redirecturl",
        "return",
        "returnto",
        "returnurl",
        "url",
        "target",
        "continue",
        "callback",
        "dest",
        "destination",
        "goto",
        "ref",
        "from",
        "to",
    }
)

_AUTH_HEADER_WORD = "authorization"
_PROXY_PREFIX = "proxy-"
_PEM_BEGIN_WORD = "-----begin "
_PEM_END_WORD = "-----end "
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED-PEM]"
_KEY_SUBSTR_HINTS = (
    "tok",
    "sec",
    "pass",
    "pw",
    "auth",
    "bear",
    "key",
    "sig",
    "cred",
    "sess",
    "sid",
    "csrf",
    "xsrf",
    "cook",
    "jwt",
    "hmac",
    "sas",
    "code",
    "cfid",
    "skoid",
    "sktid",
    "sks",
    "next",
    "redir",
    "ret",
    "url",
    "targ",
    "cont",
    "call",
    "dest",
    "goto",
    "ref",
    "from",
    "to",
)
_SIMPLE_URL_CRED_RE = re.compile(r"://[^ \t\r\n\"'<>`{}|\\^,;/@]+@")
_SIMPLE_BARE_AT_RE = re.compile(
    r"(?<![^ \t\r\n\"'<>`{}|\\^])[A-Za-z0-9][A-Za-z0-9._+:-]*@",
)


def _is_bounded_number(value, limit=MAX_COUNTER_ABS):
    kind = type(value)
    if kind is int:
        return -limit <= value <= limit
    if kind is float:
        return math.isfinite(value) and -limit <= value <= limit
    return False


def _is_positive_timeout(value, max_sec=MAX_RUNNER_TIMEOUT_SEC):
    kind = type(value)
    if kind is int:
        return 0 < value <= max_sec
    if kind is float:
        return math.isfinite(value) and 0.0 < value <= max_sec
    return False


def _strict_int_str(raw, max_digits=MAX_INT_STR_DIGITS):
    if type(raw) is not str:
        return None
    stripped = raw.strip(" \t\r\n")
    if not stripped or not _STRICT_INT_RE.match(stripped):
        return None
    digits = stripped[1:] if stripped[0] in ("+", "-") else stripped
    if len(digits) > max_digits:
        return None
    return int(stripped)


def _strict_float_str(raw):
    if type(raw) is not str:
        return None
    stripped = raw.strip(" \t\r\n")
    if not stripped or len(stripped) > MAX_FLOAT_STR_LEN or not _STRICT_FLOAT_RE.match(stripped):
        return None
    val = float(stripped)
    return val if math.isfinite(val) else None


def _exact_int_value(raw, max_abs=MAX_COUNTER_ABS):
    if type(raw) is int and -max_abs <= raw <= max_abs:
        return raw
    return None


def _validate_path(path, label="path"):
    if type(path) is not str or not path or len(path) > MAX_PATH_BYTES:
        raise ValueError("invalid %s" % label)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError("invalid control character in %s" % label)
    if ".." in path.split("/"):
        raise ValueError("%s must not contain '..'" % label)
    return path


def _validate_home_dir(value):
    _validate_path(value, "HOME directory")
    if not value.strip() or not os.path.isabs(value):
        raise ValueError("HOME directory must be an absolute path")
    if os.path.normpath(value) == "/":
        raise ValueError("HOME directory must not be '/'")
    return value


def default_root(environ=None):
    env = os.environ if environ is None else environ
    if not isinstance(env, Mapping):
        raise ValueError("invalid environment mapping")
    if "HOME" in env:
        return os.path.join(_validate_home_dir(env["HOME"]), ".stayturgid")
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except (AttributeError, KeyError, OSError) as exc:
        raise ValueError("cannot determine fallback HOME directory") from exc
    return os.path.join(_validate_home_dir(home), ".stayturgid")


def _interval(environ, name, default, floor, maximum=MAX_INTERVAL_SEC):
    if not isinstance(environ, Mapping) or type(default) is not int or type(floor) is not int:
        return default
    if name not in environ:
        return default
    raw = environ.get(name)
    if type(raw) is int:
        value = raw
    elif type(raw) is str:
        parsed = _strict_int_str(raw)
        if parsed is None:
            return default
        value = parsed
    else:
        return default
    if value <= 0 or value < floor or value > maximum:
        return default
    return value


def proc_interval_sec(environ=None):
    return _interval(os.environ if environ is None else environ, ENV_PROC_SEC, PROC_INTERVAL_SEC, 60)


def uid_interval_sec(environ=None):
    return _interval(os.environ if environ is None else environ, ENV_UID_SEC, UID_INTERVAL_SEC, 300)


def dump_timeout_sec(environ=None):
    # Under the boot loop's 60s guard, with room for process scanning.
    return _interval(os.environ if environ is None else environ, ENV_DUMP_TIMEOUT, DUMP_TIMEOUT_SEC, 5, maximum=40)


def _state_path(root):
    return os.path.join(_validate_path(root, "root"), "state", "battery-use.json")


def _log_path(root):
    return os.path.join(_validate_path(root, "root"), "logs", "battery-use.jsonl")


def _status_path(root):
    return os.path.join(_validate_path(root, "root"), "state", "batt_status.json")


# ---------------------------------------------------------------------------
# O(N) ECMA-48 ANSI/control stripper and secret/URL/header/PEM sanitizer
# ---------------------------------------------------------------------------


def _scan_csi(text, start, n):
    """Advance past CSI parameters, intermediates, and optional final byte."""
    j = start
    while j < n:
        code = ord(text[j])
        if 0x30 <= code <= 0x3F:
            j += 1
        else:
            break
    while j < n:
        code = ord(text[j])
        if 0x20 <= code <= 0x2F:
            j += 1
        else:
            break
    if j < n:
        code = ord(text[j])
        if 0x40 <= code <= 0x7E:
            return j + 1
    return j


def _scan_control_string(text, start, n, allow_bel):
    """Advance past multiline OSC/DCS/SOS/PM/APC until ST, BEL (OSC), or abort."""
    j = start
    while j < n:
        code = ord(text[j])
        if code == 0x9C:
            return j + 1
        if allow_bel and code == 0x07:
            return j + 1
        if code == 0x18 or code == 0x1A:
            return j + 1
        if code == 0x1B:
            if j + 1 < n and text[j + 1] == "\\":
                return j + 2
            return j
        j += 1
    return n


def _strip_ansi_and_controls(text):
    """Manual O(N) ECMA-48 stripper preserving LF and TAB while dropping C0/DEL/C1."""
    if type(text) is not str or not text:
        return ""
    search = _CTRL_OR_ESC_RE.search
    hit = search(text, 0)
    if hit is None:
        return text
    out = []
    n = len(text)
    chunk_start = 0
    while hit is not None:
        i = hit.start()
        if i > chunk_start:
            out.append(text[chunk_start:i])
        code = ord(text[i])
        if code == 0x1B:
            if i + 1 >= n:
                i += 1
            else:
                nxt = ord(text[i + 1])
                if nxt == 0x5B:
                    i = _scan_csi(text, i + 2, n)
                elif nxt in _STRING_INTRO_ESC:
                    i = _scan_control_string(text, i + 2, n, allow_bel=(nxt == 0x5D))
                elif nxt in _ESC_NF_INTERMEDIATES:
                    j = i + 2
                    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                        j += 1
                    if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                        i = j + 1
                    else:
                        i = i + 1
                elif 0x30 <= nxt <= 0x7E:
                    i += 2
                else:
                    # Drop lone ESC so sequences such as ESC + "/def" yield "/def".
                    i += 1
        elif code == 0x9B:
            i = _scan_csi(text, i + 1, n)
        elif code in _STRING_INTRO_C1:
            i = _scan_control_string(text, i + 1, n, allow_bel=(code == 0x9D))
        else:
            i += 1
        chunk_start = i
        hit = search(text, i) if i < n else None
    if chunk_start < n:
        out.append(text[chunk_start:])
    return "".join(out)


def _scrub_pem(text):
    """Single-pass O(N) redaction for complete, truncated, and bare PEM headers."""
    low = text.lower()
    if _PEM_BEGIN_WORD not in low:
        return text
    n = len(text)
    pos = 0
    next_end = 0
    cached_nl = -2
    out = []
    while pos < n:
        b = low.find(_PEM_BEGIN_WORD, pos)
        if b < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:b])
        if cached_nl != -1 and cached_nl < b:
            cached_nl = text.find("\n", b)
        line_end = n if cached_nl < 0 else cached_nl
        label_end = text.find("-----", b + len(_PEM_BEGIN_WORD), min(line_end, b + len(_PEM_BEGIN_WORD) + 128))
        label = text[b + len(_PEM_BEGIN_WORD) : label_end].strip() if label_end >= 0 else ""
        if not label or not _PEM_LABEL_RE.match(label):
            out.append(_REDACTED_PEM)
            pos = line_end
            continue
        after_header = label_end + 5
        if next_end != -1 and next_end < after_header:
            next_end = low.find(_PEM_END_WORD, after_header)
        if next_end >= after_header:
            end_dash = text.find("-----", next_end + len(_PEM_END_WORD), min(n, next_end + len(_PEM_END_WORD) + 128))
            if end_dash >= 0 and "\n" not in text[next_end + len(_PEM_END_WORD) : end_dash]:
                out.append(_REDACTED_PEM)
                pos = end_dash + 5
                continue
        # Truncated PEM block: drop header line plus contiguous base64/DEK lines.
        out.append(_REDACTED_PEM)
        pos = line_end
        while pos < n and text[pos] == "\n":
            nl2 = text.find("\n", pos + 1)
            seg_end = n if nl2 < 0 else nl2
            nxt_line = text[pos + 1 : seg_end].strip()
            nxt_low = nxt_line.lower()
            if nxt_line and (
                _PEM_BODY_LINE_RE.match(nxt_line) or nxt_low.startswith("proc-type:") or nxt_low.startswith("dek-info:")
            ):
                pos = seg_end
            else:
                break
    return "".join(out)


def _is_header_boundary_before(text, idx):
    if idx <= 0:
        return True
    ch = text[idx - 1]
    return not (ch.isascii() and (ch.isalnum() or ch == "_" or ch == "-"))


def _scrub_auth_headers(text):
    """O(N) scrubber for Authorization and Proxy-Authorization header values."""
    low = text.lower()
    if _AUTH_HEADER_WORD not in low:
        return text
    n = len(text)
    pos = 0
    out = []
    while pos < n:
        hit = low.find(_AUTH_HEADER_WORD, pos)
        if hit < 0:
            out.append(text[pos:])
            break
        start = hit
        if hit >= len(_PROXY_PREFIX) and low[hit - len(_PROXY_PREFIX) : hit] == _PROXY_PREFIX:
            start = hit - len(_PROXY_PREFIX)
        if not _is_header_boundary_before(text, start):
            out.append(text[pos : hit + len(_AUTH_HEADER_WORD)])
            pos = hit + len(_AUTH_HEADER_WORD)
            continue
        after_name = hit + len(_AUTH_HEADER_WORD)
        j = after_name
        name_quote = ""
        name_escaped = False
        if start > 0 and text[start - 1] in ('"', "'"):
            name_quote = text[start - 1]
            if name_quote == '"' and start > 1 and text[start - 2] == "\\":
                name_escaped = True
        if name_quote:
            if name_escaped and text[j : j + 2] == '\\"':
                j += 2
            elif not name_escaped and j < n and text[j] == name_quote:
                j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if j >= n or text[j] != ":":
            out.append(text[pos:after_name])
            pos = after_name
            continue
        colon_end = j + 1
        while colon_end < n and text[colon_end] in (" ", "\t"):
            colon_end += 1
        out.append(text[pos:colon_end])
        if name_quote and name_escaped and text[colon_end : colon_end + 2] == '\\"':
            k = colon_end + 2
            closed = False
            while k < n:
                ch = text[k]
                if ch == "\n":
                    break
                if text[k : k + 2] == '\\"':
                    k += 2
                    closed = True
                    break
                if ch == "\\" and k + 1 < n and text[k + 1] != "\n":
                    k += 2
                    continue
                k += 1
            out.append('\\"' + _REDACTED + ('\\"' if closed else ""))
            pos = min(k, n)
            continue
        if colon_end < n and text[colon_end] in ('"', "'") and name_quote:
            val_quote = text[colon_end]
            k = colon_end + 1
            while k < n:
                ch = text[k]
                if ch == "\n":
                    break
                if ch == "\\":
                    k += 2
                    continue
                if ch == val_quote:
                    k += 1
                    break
                k += 1
            out.append(val_quote + _REDACTED + (val_quote if k > colon_end and text[k - 1] == val_quote else ""))
            pos = min(k, n)
            continue
        k = colon_end
        while k < n:
            ch = text[k]
            if ch == "\\":
                if k + 1 < n and text[k + 1] != "\n":
                    k += 2
                    continue
                k += 1
                continue
            if ch == "\n":
                # Continue only across comma-folded multiline auth headers (e.g. Digest).
                prev = k - 1
                while prev >= colon_end and text[prev] in (" ", "\t"):
                    prev -= 1
                if prev >= colon_end and text[prev] == ",":
                    k += 1
                    continue
                break
            k += 1
        out.append(_REDACTED)
        pos = k
    return "".join(out)


def _has_real_pct(text):
    if "%" not in text:
        return False
    cur = text
    for _ in range(MAX_PCT_ROUNDS):
        if _NON_25_PCT_RE.search(cur) is not None:
            return True
        if "%25" not in cur:
            return False
        nxt = cur.replace("%25", "%")
        if nxt == cur:
            return False
        cur = nxt
    return _NON_25_PCT_RE.search(cur) is not None


def _unquote_bounded(text, rounds=MAX_PCT_ROUNDS):
    cur = text
    for _ in range(rounds):
        if not _has_real_pct(cur):
            break
        nxt = unquote(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_secret_param_name(name):
    raw = _unquote_bounded(name) if "%" in name else name
    raw = raw.strip().lower()
    if not raw:
        return False
    if raw.isascii() and raw.isalnum():
        return raw in _SECRET_PARAM_TOKENS or raw in _SECRET_PARAM_FLAT
    flat = "".join(ch for ch in raw if ch.isascii() and ch.isalnum())
    if flat in _SECRET_PARAM_FLAT:
        return True
    for part in _WORD_SPLIT_RE.split(raw):
        if part and part in _SECRET_PARAM_TOKENS:
            return True
    return False


def _is_nested_url_param(name):
    raw = _unquote_bounded(name) if "%" in name else name
    raw = raw.strip().lower()
    if not raw:
        return False
    if raw.isascii() and raw.isalnum():
        return raw in _NESTED_URL_KEYS
    flat = "".join(ch for ch in raw if ch.isascii() and ch.isalnum())
    return flat in _NESTED_URL_KEYS


def _is_host_port_prefix(prefix):
    if not prefix:
        return False
    if prefix[0] == "[":
        close = prefix.find("]")
        if close <= 1:
            return False
        if not _IPV6_CHARS_RE.match(prefix[1:close]):
            return False
        tail = prefix[close + 1 :]
        if not tail:
            return True
        if tail[0] != ":":
            return False
        port = tail[1:]
        return bool(port) and len(port) <= 5 and port.isascii() and port.isdigit() and 1 <= int(port) <= 65535
    if ":" in prefix:
        if prefix.count(":") != 1:
            return False
        host, port = prefix.split(":", 1)
        if not host or not _HOST_CHARS_RE.match(host):
            return False
        return bool(port) and len(port) <= 5 and port.isascii() and port.isdigit() and 1 <= int(port) <= 65535
    return bool(_HOST_CHARS_RE.match(prefix))


def _find_userinfo_at(segment):
    """Return index of the final authority '@' in segment, or -1 if path/handle."""
    at = segment.find("@")
    if at < 0:
        return -1
    last_at = -1
    seen_prefix = False
    scan_pos = 0
    while at >= 0:
        if at > 0:
            if segment[at - 1] != "/":
                if not seen_prefix:
                    for ch in segment[scan_pos:at]:
                        if ch == ":" or (ch.isascii() and ch.isalnum()):
                            seen_prefix = True
                            break
                    scan_pos = at
                if seen_prefix:
                    last_at = at
            else:
                prefix_start = last_at + 1
                before_slash = segment[prefix_start : at - 1]
                if before_slash:
                    if before_slash.endswith(":") or before_slash.endswith(":/") or "://" in before_slash:
                        last_at = at
                    else:
                        host_part = before_slash.split("/", 1)[0]
                        if not _is_host_port_prefix(host_part):
                            last_at = at
        at = segment.find("@", at + 1)
    return last_at


def _maybe_scrub_pct_value(value, depth):
    if depth >= MAX_SCRUB_DEPTH or not _has_real_pct(value):
        return value
    decoded = _unquote_bounded(value)
    if decoded == value:
        return value
    if (
        "?" not in decoded
        and "#" not in decoded
        and "=" not in decoded
        and "@" not in decoded
        and ";" not in decoded
        and "://" not in decoded
    ):
        return value
    scrubbed = _scrub_urls_and_params(decoded, depth + 1)
    if _AUTH_HEADER_WORD in scrubbed.lower():
        scrubbed = _scrub_auth_headers(scrubbed)
    return scrubbed if scrubbed != decoded else value


def _scrub_matrix_path(path, depth):
    if ";" not in path:
        if "%" in path and depth < MAX_SCRUB_DEPTH:
            return _maybe_scrub_pct_value(path, depth)
        return path
    parts = path.split(";")
    first = parts[0]
    if "=" in first and "/" not in first:
        first = _scrub_param_pairs(first, depth)
    elif "%" in first and depth < MAX_SCRUB_DEPTH:
        first = _maybe_scrub_pct_value(first, depth)
    out = [first]
    for part in parts[1:]:
        if "/" in part:
            item, slash, tail = part.partition("/")
        else:
            item, slash, tail = part, "", ""
        if "=" in item:
            key, val = item.split("=", 1)
            if _is_secret_param_name(key):
                item = key + "=" + _REDACTED
            else:
                is_nested = _is_nested_url_param(key)
                if is_nested or "%" in val or "@" in val or "://" in val:
                    item = key + "=" + _scrub_nested_param_value(val, is_nested, depth)
        elif "%" in item and depth < MAX_SCRUB_DEPTH:
            item = _maybe_scrub_pct_value(item, depth)
        if tail and "%" in tail and depth < MAX_SCRUB_DEPTH:
            tail = _maybe_scrub_pct_value(tail, depth)
        out.append(";" + item + slash + tail)
    return "".join(out)


def _scrub_nested_param_value(val, is_nested, depth):
    if depth >= MAX_SCRUB_DEPTH or not val:
        return val
    if _has_real_pct(val):
        decoded = _unquote_bounded(val)
        if decoded != val and (
            is_nested
            or "?" in decoded
            or "#" in decoded
            or "=" in decoded
            or "@" in decoded
            or ";" in decoded
            or "://" in decoded
        ):
            scrubbed = _scrub_urls_and_params(decoded, depth + 1)
            if _AUTH_HEADER_WORD in scrubbed.lower():
                scrubbed = _scrub_auth_headers(scrubbed)
            if scrubbed != decoded:
                return scrubbed
    if is_nested or "?" in val or "#" in val or ";" in val or "@" in val or "://" in val:
        return _scrub_urls_and_params(val, depth + 1)
    return val


def _scrub_pair(pair, depth):
    if "=" in pair:
        key, val = pair.split("=", 1)
        if _is_secret_param_name(key):
            return key + "=" + _REDACTED
        is_nested = _is_nested_url_param(key)
        if is_nested or "%" in val or "?" in val or "#" in val or "@" in val or "://" in val:
            return key + "=" + _scrub_nested_param_value(val, is_nested, depth)
        return pair
    if "%" in pair and depth < MAX_SCRUB_DEPTH:
        return _maybe_scrub_pct_value(pair, depth)
    return pair


def _scrub_param_pairs(segment, depth):
    if "=" not in segment and "%" not in segment:
        return segment
    if ";" not in segment:
        if "&" not in segment:
            return _scrub_pair(segment, depth)
        return "&".join(_scrub_pair(pair, depth) for pair in segment.split("&"))
    out = []
    pos = 0
    n = len(segment)
    amp = segment.find("&", 0)
    semi = segment.find(";", 0)
    while pos <= n:
        if amp != -1 and amp < pos:
            amp = segment.find("&", pos)
        if semi != -1 and semi < pos:
            semi = segment.find(";", pos)
        if amp < 0 and semi < 0:
            end = n
            delim = ""
        elif amp < 0:
            end = semi
            delim = ";"
        elif semi < 0:
            end = amp
            delim = "&"
        elif amp < semi:
            end = amp
            delim = "&"
        else:
            end = semi
            delim = ";"
        out.append(_scrub_pair(segment[pos:end], depth) + delim)
        if end == n:
            break
        pos = end + 1
    return "".join(out)


def _scrub_qf_tail(tail, depth):
    """Scrub query (?) and fragment (#) sections in linear time."""
    if not tail:
        return tail
    if "=" not in tail and "%" not in tail:
        return tail
    hash_at = tail.find("#")
    if hash_at < 0:
        return _scrub_param_pairs(tail, depth)
    q_part = tail[:hash_at]
    f_part = tail[hash_at + 1 :]
    return _scrub_param_pairs(q_part, depth) + "#" + _scrub_param_pairs(f_part, depth)


def _find_scheme_starts(text):
    """Find all (scheme_start, sep_index, scheme_lower) tuples in a single O(N) pass."""
    hits = []
    pos = 0
    find = text.find
    scheme_chars = _SCHEME_CHARS
    while True:
        sep = find("://", pos)
        if sep < 0:
            break
        pos = sep + 3
        s = sep
        limit = sep - 32 if sep > 32 else 0
        while s > limit and text[s - 1] in scheme_chars:
            s -= 1
        # Support jdbc:<subscheme>:// prefixes.
        if s >= 5 and text[s - 1] == ":" and text[s - 5 : s - 1].lower() == "jdbc":
            s -= 5
        if s == sep:
            continue
        ch0 = text[s]
        if not (ch0.isascii() and ch0.isalpha()):
            continue
        if s > 0 and text[s - 1] in scheme_chars:
            continue
        hits.append((s, sep, text[s:sep].lower()))
    return hits


def _find_qf_pos(text, start, end):
    q = text.find("?", start, end)
    h = text.find("#", start, end)
    if q < 0:
        return h
    if h < 0:
        return q
    return q if q < h else h


def _scrub_url_slice(url, sep_rel, scheme, depth):
    auth_start = sep_rel + 3
    if "@" not in url and ";" not in url and "?" not in url and "#" not in url and "%" not in url:
        return url
    n = len(url)
    has_q = "?" in url
    has_h = "#" in url
    if has_q or has_h:
        if has_q and has_h:
            qf = _find_qf_pos(url, auth_start, n)
        elif has_q:
            qf = url.find("?", auth_start, n)
        else:
            qf = url.find("#", auth_start, n)
    else:
        qf = -1
    auth_end = n if qf < 0 else qf
    authority_and_path = url[auth_start:auth_end]
    prefix = url[:auth_start]
    if "@" in authority_and_path:
        if authority_and_path[0] == "@" and scheme not in _KNOWN_SCHEMES:
            prefix = ""
            authority_and_path = _REDACTED + authority_and_path
        else:
            at = _find_userinfo_at(authority_and_path)
            if at >= 0:
                authority_and_path = _REDACTED + authority_and_path[at:]
    if ";" in authority_and_path or "%" in authority_and_path:
        authority_and_path = _scrub_matrix_path(authority_and_path, depth)
    if qf < 0:
        return prefix + authority_and_path
    marker = url[qf]
    tail = _scrub_qf_tail(url[qf + 1 :], depth)
    return prefix + authority_and_path + marker + tail


def _scrub_bare_token(token, depth):
    if not token:
        return token
    has_at = "@" in token
    has_semi = ";" in token
    has_q = "?" in token
    has_h = "#" in token
    has_pct = "%" in token
    has_eq = "=" in token
    if not (has_at or has_semi or has_q or has_h or has_pct or has_eq):
        return token
    if has_at and not (has_semi or has_q or has_h or has_pct or has_eq):
        at = _find_userinfo_at(token)
        return _REDACTED + token[at:] if at >= 0 else token
    n = len(token)
    if has_q or has_h:
        qf = _find_qf_pos(token, 0, n)
    else:
        qf = -1
    head_end = n if qf < 0 else qf
    head = token[:head_end]
    if has_at and "@" in head:
        key_prefix = ""
        work = head
        eq_pos = head.find("=")
        colon_pos = head.find(":")
        at_pos = head.find("@")
        if eq_pos > 0 and (colon_pos < 0 or eq_pos < colon_pos) and eq_pos < at_pos:
            key = head[:eq_pos]
            if _is_secret_param_name(key):
                return key + "=" + _REDACTED
            key_prefix = head[: eq_pos + 1]
            work = head[eq_pos + 1 :]
        at = _find_userinfo_at(work)
        if at >= 0:
            head = key_prefix + _REDACTED + work[at:]
    if has_semi and ";" in head:
        head = _scrub_matrix_path(head, depth)
    elif has_eq and "=" in head and qf < 0:
        if "," in head:
            head = ",".join(
                _scrub_param_pairs(chunk, depth) if "=" in chunk or "%" in chunk else chunk for chunk in head.split(",")
            )
        else:
            head = _scrub_param_pairs(head, depth)
    elif has_pct and "%" in head and depth < MAX_SCRUB_DEPTH:
        head = _maybe_scrub_pct_value(head, depth)
    if qf < 0:
        return head
    marker = token[qf]
    tail = _scrub_qf_tail(token[qf + 1 :], depth)
    return head + marker + tail


def _scrub_non_url_segment(segment, depth):
    if not segment or segment in (",", ";"):
        return segment
    if (
        "@" not in segment
        and ";" not in segment
        and "?" not in segment
        and "#" not in segment
        and "=" not in segment
        and not _has_real_pct(segment)
    ):
        return segment
    parts = _HARD_DELIM_SPLIT_RE.split(segment)
    for i in range(0, len(parts), 2):
        tok = parts[i]
        if tok:
            parts[i] = _scrub_bare_token(tok, depth)
    return "".join(parts)


def _scrub_urls_and_params(text, depth=0):
    """O(N) URL, authority, matrix, query/fragment, and bounded pct scrubber."""
    if not text or depth > MAX_SCRUB_DEPTH:
        return text
    has_at = "@" in text
    has_q = "?" in text
    has_h = "#" in text
    has_eq = "=" in text
    has_pct = _has_real_pct(text)
    if not (has_at or has_q or has_h or has_eq or has_pct):
        return text
    if not has_at and not has_pct and (has_q or has_h or has_eq):
        low = text.lower()
        if not any(hint in low for hint in _KEY_SUBSTR_HINTS):
            return text
    if "://" not in text:
        if has_at and not (has_q or has_h or has_eq or has_pct or ";" in text) and "/@" not in text:
            replaced, n_subs = _SIMPLE_BARE_AT_RE.subn(_REDACTED + "@", text)
            if n_subs == text.count("@"):
                return replaced
        return _scrub_non_url_segment(text, depth)
    if has_at and not (has_q or has_h or has_eq or has_pct) and "/@" not in text:
        replaced, n_subs = _SIMPLE_URL_CRED_RE.subn("://" + _REDACTED + "@", text)
        if n_subs > 0 and n_subs == text.count("@"):
            return replaced
    schemes = _find_scheme_starts(text)
    if not schemes:
        return _scrub_non_url_segment(text, depth)
    n = len(text)
    out = []
    pos = 0
    hard_end = -1
    idx = 0
    num_schemes = len(schemes)
    known = _KNOWN_SCHEMES
    while idx < num_schemes:
        u_start, u_sep, u_scheme = schemes[idx]
        if u_start < pos:
            idx += 1
            continue
        if u_start > pos:
            gap = text[pos:u_start]
            out.append(gap if gap in (",", ";") else _scrub_non_url_segment(gap, depth))
        if hard_end < u_sep + 3:
            hit = _HARD_DELIM_RE.search(text, u_sep + 3)
            hard_end = n if hit is None else hit.start()
        u_end = hard_end
        nxt_idx = idx + 1
        has_delim = False
        scan_from = u_sep + 3
        while nxt_idx < num_schemes:
            ns, _, ns_scheme = schemes[nxt_idx]
            if ns >= hard_end:
                break
            if ns > u_sep + 3 and text[ns - 1] in (",", ";"):
                u_end = ns - 1
                break
            if not has_delim and ns > scan_from:
                seg = text[scan_from:ns]
                if "/" in seg or "?" in seg or "#" in seg:
                    has_delim = True
                scan_from = ns
            if has_delim and ns_scheme in known and ns > u_sep + 3:
                u_end = ns
                break
            nxt_idx += 1
        out.append(_scrub_url_slice(text[u_start:u_end], u_sep - u_start, u_scheme, depth))
        pos = u_end
        idx = nxt_idx
    if pos < n:
        out.append(_scrub_non_url_segment(text[pos:], depth))
    return "".join(out)


def _sanitize_text(text):
    """Strip ECMA-48 controls and scrub secrets from untrusted/diagnostic strings."""
    if type(text) is not str or not text:
        return ""
    cleaned = _strip_ansi_and_controls(text)
    if not cleaned:
        return ""
    cleaned = _scrub_pem(cleaned)
    cleaned = _scrub_auth_headers(cleaned)
    cleaned = _scrub_urls_and_params(cleaned, 0)
    return cleaned


# ---------------------------------------------------------------------------
# Strict dir_fd file I/O, macOS root alias check, and non-recursive JSON gate
# ---------------------------------------------------------------------------


def _open_macos_root_alias(root_fd, name):
    """Resolve macOS /var, /tmp, /etc -> private/<name> without clearing O_NOFOLLOW."""
    if sys.platform != "darwin" or name not in _MACOS_ROOT_ALIASES:
        raise OSError(errno.ELOOP, "refusing symlink at root")
    lst = os.lstat(name, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, "untrusted root alias symlink")
    target = os.readlink(name, dir_fd=root_fd)
    if target not in ("private/" + name, "/private/" + name):
        raise OSError(errno.ELOOP, "unexpected root alias target")
    private_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        private_st = os.fstat(private_fd)
        if not stat.S_ISDIR(private_st.st_mode) or private_st.st_uid != 0 or (private_st.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "untrusted private directory")
        leaf_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=private_fd)
        try:
            leaf_st = os.fstat(leaf_fd)
            mode_ok = (leaf_st.st_mode & 0o022) == 0 or (name == "tmp" and stat.S_IMODE(leaf_st.st_mode) == 0o1777)
            if not stat.S_ISDIR(leaf_st.st_mode) or leaf_st.st_uid != 0 or not mode_ok:
                raise OSError(errno.EPERM, "untrusted root alias directory")
            return leaf_fd
        except BaseException:
            os.close(leaf_fd)
            raise
    finally:
        os.close(private_fd)


def _open_parent_dir(path, create=False):
    """Walk parent directories with dir_fd + O_NOFOLLOW; return (dir_fd, basename)."""
    _validate_path(path, "path")
    if _O_NOFOLLOW == 0:
        raise OSError(errno.ENOSYS, "O_NOFOLLOW unavailable")
    parts = [part for part in path.split("/") if part and part != "."]
    if not parts or path.endswith("/"):
        raise ValueError("path must name a file")
    parent_parts = parts[:-1]
    basename = parts[-1]
    if basename in (".", "..") or "/" in basename or "\x00" in basename:
        raise ValueError("invalid file name")
    is_abs = path.startswith("/")
    cur_fd = os.open("/" if is_abs else ".", _DIR_OPEN_FLAGS)
    try:
        for depth, part in enumerate(parent_parts):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    exc.errno == errno.ELOOP
                    and is_abs
                    and depth == 0
                    and sys.platform == "darwin"
                    and part in _MACOS_ROOT_ALIASES
                ):
                    next_fd = _open_macos_root_alias(cur_fd, part)
                elif exc.errno == errno.ENOENT and create:
                    try:
                        os.mkdir(part, 0o700, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                else:
                    raise
            st = os.fstat(next_fd)
            if not stat.S_ISDIR(st.st_mode):
                os.close(next_fd)
                raise OSError(errno.ENOTDIR, "parent component is not a directory")
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd, basename
    except BaseException:
        os.close(cur_fd)
        raise


def _read_file_bounded(path, max_bytes, check_st_size=True):
    dir_fd, basename = _open_parent_dir(path, create=False)
    try:
        fd = os.open(basename, _FILE_READ_FLAGS, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            if check_st_size and st.st_size > max_bytes:
                raise ValueError("file exceeds size limit")
            chunks = []
            total = 0
            while True:
                to_read = min(65536, max_bytes + 1 - total)
                chunk = os.read(fd, to_read)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("file exceeds size limit")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def _write_all(fd, payload):
    view = memoryview(payload)
    written = 0
    total = len(payload)
    while written < total:
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError(errno.EIO, "short write")
        written += count


def _fsync_dir_fd(dir_fd):
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _DIR_FSYNC_IGNORED_ERRNOS:
            raise


def _atomic_write_text(path, content, mode=0o600):
    if type(content) is not str:
        raise TypeError("content must be str")
    payload = content.encode("utf-8", "strict")
    dir_fd, target_name = _open_parent_dir(path, create=True)
    tmp_name = None
    tmp_fd = -1
    orig_dev = None
    orig_ino = None
    replaced = False
    try:
        try:
            existing = os.lstat(target_name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise OSError(errno.ELOOP, "refusing to replace symlink")
            if not stat.S_ISREG(existing.st_mode):
                raise OSError(errno.EINVAL, "target is not a regular file")
        prefix = target_name[:64]
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        for _ in range(16):
            candidate = ".%s.%s.tmp" % (prefix, os.urandom(12).hex())
            try:
                tmp_fd = os.open(candidate, flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_name is None or tmp_fd < 0:
            raise OSError(errno.EEXIST, "could not allocate temporary file")
        st = os.fstat(tmp_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise OSError(errno.EINVAL, "temporary file failed verification")
        orig_dev = st.st_dev
        orig_ino = st.st_ino
        _write_all(tmp_fd, payload)
        os.fchmod(tmp_fd, mode)
        os.fsync(tmp_fd)
        lst = os.lstat(tmp_name, dir_fd=dir_fd)
        if not stat.S_ISREG(lst.st_mode) or lst.st_nlink != 1 or lst.st_dev != orig_dev or lst.st_ino != orig_ino:
            raise OSError(errno.EINVAL, "temporary file identity changed")
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
    finally:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_name is not None and not replaced and orig_dev is not None and orig_ino is not None:
            try:
                lst = os.lstat(tmp_name, dir_fd=dir_fd)
                if stat.S_ISREG(lst.st_mode) and lst.st_dev == orig_dev and lst.st_ino == orig_ino:
                    os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _scan_json_string(text, start, n):
    """Validate JSON string escapes and reject unescaped controls or lone surrogates."""
    i = start + 1
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("raw surrogate in JSON string")
        if ch == '"':
            return i + 1
        if code < 0x20:
            raise ValueError("unescaped control char in JSON string")
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("unterminated JSON escape")
            esc = text[i + 1]
            if esc in _JSON_ESCAPES:
                i += 2
                continue
            if esc == "u":
                hex4 = text[i + 2 : i + 6]
                if not _ASCII_HEX_RE.match(hex4):
                    raise ValueError("invalid JSON unicode escape")
                val = int(hex4, 16)
                if 0xDC00 <= val <= 0xDFFF:
                    raise ValueError("unpaired low surrogate in JSON string")
                if 0xD800 <= val <= 0xDBFF:
                    if text[i + 6 : i + 8] != "\\u":
                        raise ValueError("unpaired high surrogate in JSON string")
                    low_hex4 = text[i + 8 : i + 12]
                    if not _ASCII_HEX_RE.match(low_hex4):
                        raise ValueError("invalid low surrogate escape")
                    low_val = int(low_hex4, 16)
                    if not (0xDC00 <= low_val <= 0xDFFF):
                        raise ValueError("invalid surrogate pair")
                    i += 12
                    continue
                i += 6
                continue
            raise ValueError("invalid JSON escape sequence")
        i += 1
    raise ValueError("unterminated JSON string")


def _scan_json_number(text, start, n):
    """Validate RFC 8259 number syntax and bound integer/exponent digits."""
    i = start
    if text[i] == "-":
        i += 1
        if i >= n:
            raise ValueError("invalid JSON number")
    int_start = i
    if text[i] == "0":
        i += 1
        if i < n and "0" <= text[i] <= "9":
            raise ValueError("leading zero in JSON number")
    elif "1" <= text[i] <= "9":
        while i < n and "0" <= text[i] <= "9":
            i += 1
    else:
        raise ValueError("invalid JSON number")
    int_digits = i - int_start
    if int_digits > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    if i < n and text[i] == ".":
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == frac_start:
            raise ValueError("invalid JSON fraction")
        if i - frac_start > MAX_JSON_INT_DIGITS:
            raise ValueError("JSON fraction exceeds digit limit")
    if i < n and text[i] in ("e", "E"):
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        exp_digits = i - exp_start
        if exp_digits == 0 or exp_digits > MAX_JSON_EXP_DIGITS:
            raise ValueError("invalid JSON exponent")
    if i - start > MAX_JSON_NUMBER_CHARS:
        raise ValueError("JSON number too long")
    return i


def _validate_json_text(text, max_depth=MAX_JSON_DEPTH, max_nodes=MAX_JSON_NODES):
    """O(N) non-recursive JSON pre-parse gate rejecting bombs, deep nesting, d4301, surrogates."""
    if type(text) is not str:
        raise ValueError("JSON input must be str")
    n = len(text)
    i = 0
    nodes = 0
    stack = []
    # States: 0=VALUE, 1=OBJ_KEY_OR_END, 2=OBJ_KEY, 3=OBJ_COLON, 4=OBJ_AFTER_VAL, 5=ARR_VAL_OR_END, 6=ARR_AFTER_VAL, 7=DONE
    state = 0

    def _skip_ws(pos):
        while pos < n and text[pos] in (" ", "\t", "\r", "\n"):
            pos += 1
        return pos

    def _bump_node():
        nonlocal nodes
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON node count exceeds limit")

    while True:
        i = _skip_ws(i)
        if state == 7:
            if i != n:
                raise ValueError("trailing JSON data")
            return
        if i >= n:
            raise ValueError("unexpected end of JSON")
        ch = text[i]
        if state == 1:
            if ch == "}":
                state = stack.pop()[0]
                i += 1
                continue
            state = 2
        if state == 2:
            if ch != '"':
                raise ValueError("expected JSON object key")
            _bump_node()
            i = _scan_json_string(text, i, n)
            state = 3
            continue
        if state == 3:
            if ch != ":":
                raise ValueError("expected ':' in JSON object")
            i += 1
            state = 0
            continue
        if state == 4:
            if ch == ",":
                i += 1
                state = 2
                continue
            if ch == "}":
                state = stack.pop()[0]
                i += 1
                continue
            raise ValueError("expected ',' or '}' in JSON object")
        if state == 5:
            if ch == "]":
                state = stack.pop()[0]
                i += 1
                continue
            state = 0
        if state == 6:
            if ch == ",":
                i += 1
                state = 0
                continue
            if ch == "]":
                state = stack.pop()[0]
                i += 1
                continue
            raise ValueError("expected ',' or ']' in JSON array")
        # state == 0 (VALUE)
        after = 7 if not stack else stack[-1][1]
        if ch == "{":
            _bump_node()
            if len(stack) + 1 > max_depth:
                raise ValueError("JSON nesting depth exceeds limit")
            stack.append((after, 4))
            i += 1
            state = 1
            continue
        if ch == "[":
            _bump_node()
            if len(stack) + 1 > max_depth:
                raise ValueError("JSON nesting depth exceeds limit")
            stack.append((after, 6))
            i += 1
            state = 5
            continue
        if ch == '"':
            _bump_node()
            i = _scan_json_string(text, i, n)
            state = after
            continue
        if ch == "t":
            if text[i : i + 4] != "true":
                raise ValueError("invalid JSON literal")
            _bump_node()
            i += 4
            state = after
            continue
        if ch == "f":
            if text[i : i + 5] != "false":
                raise ValueError("invalid JSON literal")
            _bump_node()
            i += 5
            state = after
            continue
        if ch == "n":
            if text[i : i + 4] != "null":
                raise ValueError("invalid JSON literal")
            _bump_node()
            i += 4
            state = after
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            _bump_node()
            i = _scan_json_number(text, i, n)
            state = after
            continue
        raise ValueError("unexpected JSON token")


def _strict_object_pairs_hook(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_json_constant(token):
    raise ValueError("disallowed JSON constant: %s" % token)


def _parse_json_float(token):
    if len(token) > MAX_JSON_NUMBER_CHARS:
        raise ValueError("JSON float too long")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_json_int(token):
    digits = token[1:] if token.startswith("-") else token
    if not digits or len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer too long")
    return int(token)


def _load_json_dict(path, max_bytes):
    try:
        raw = _read_file_bounded(path, max_bytes, check_st_size=True)
        text = raw.decode("utf-8", "strict")
        _validate_json_text(text)
        data = json.loads(
            text,
            strict=True,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_constant=_reject_json_constant,
            parse_float=_parse_json_float,
            parse_int=_parse_json_int,
        )
    except (OSError, ValueError):
        return {}
    return data if type(data) is dict else {}


def load_state(path):
    return _load_json_dict(path, MAX_STATE_BYTES)


def save_state(path, state):
    if type(state) is not dict:
        raise TypeError("state must be a dict")
    text = json.dumps(state, sort_keys=True, allow_nan=False) + "\n"
    if len(text.encode("utf-8", "strict")) > MAX_STATE_BYTES:
        raise ValueError("state exceeds size limit")
    _atomic_write_text(path, text, mode=0o600)


def append_log(path, sample):
    payload = (json.dumps(sample, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode(
        "utf-8", "strict"
    )
    if len(payload) > MAX_LOG_ENTRY_BYTES:
        raise ValueError("log entry exceeds size limit")
    dir_fd, target_name = _open_parent_dir(path, create=True)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        fd = os.open(target_name, flags, 0o600, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "log path is not a regular file")
            if st.st_nlink != 1:
                raise OSError(errno.EMLINK, "log path has unexpected hard links")
            if st.st_size + len(payload) > MAX_LOG_FILE_BYTES:
                raise ValueError("log file exceeds size limit")
            if st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
            _write_all(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir_fd(dir_fd)
    finally:
        os.close(dir_fd)


def _omit(row):
    return {k: v for k, v in row.items() if v is not None and v != [] and v != {}}


def fork_due(root=None, now=None, environ=None):
    """True when the already-running boot loop should fork this process.

    Uses the later of a completed sample and an attempt. ``start_adb.py``
    records the attempt before the fork, so a dump killed by the guard
    timeout does not retry on the next 5-minute pass.
    """
    root = default_root() if root is None else _validate_path(root, "root")
    now_val = time.time() if now is None else now
    if not _is_bounded_number(now_val, limit=10**15):
        raise ValueError("invalid timestamp")
    state = load_state(_state_path(root))
    last = 0.0
    for key in ("proc_ts", "attempt_ts"):
        raw = state.get(key)
        if _is_bounded_number(raw, limit=10**15):
            last = max(last, float(raw))
    if last <= 0:
        return True
    return float(now_val) - last >= proc_interval_sec(environ)


def mark_attempt(root=None, now=None):
    root = default_root() if root is None else _validate_path(root, "root")
    now_val = time.time() if now is None else now
    if not _is_bounded_number(now_val, limit=10**15):
        raise ValueError("invalid timestamp")
    path = _state_path(root)
    state = load_state(path)
    state["attempt_ts"] = int(now_val)
    save_state(path, state)


def _iter_lf_lines(text):
    """Yield lines split strictly on LF (stripping a single trailing CR)."""
    start = 0
    n = len(text)
    while start <= n:
        end = text.find("\n", start)
        if end < 0:
            yield text[start:].removesuffix("\r")
            return
        yield text[start:end].removesuffix("\r")
        start = end + 1


def no_local_adb(root, environ=None):
    environ = os.environ if environ is None else environ
    if isinstance(environ, Mapping):
        raw_flag = environ.get("STAYTURGID_NO_LOCAL_ADB")
        if type(raw_flag) is str and raw_flag == "1":
            return True
    path = os.path.join(_validate_path(root, "root"), "env")
    try:
        text = _read_file_bounded(path, MAX_ENV_BYTES, check_st_size=True).decode("utf-8", "replace")
    except (OSError, ValueError):
        return False
    for line in _iter_lf_lines(text):
        line = line.strip()
        if line.startswith("export STAYTURGID_NO_LOCAL_ADB="):
            return line.split("=", 1)[1].strip().strip('"').strip("'") == "1"
    return False


def dumpsys_command(timeout_sec):
    """Since-last-charge checkin. Never ``--reset``; see the module docstring."""
    if type(timeout_sec) is not int or not (1 <= timeout_sec <= MAX_DUMP_TIMEOUT_CMD_SEC):
        raise ValueError("invalid dumpsys timeout")
    return [
        "timeout",
        str(timeout_sec),
        "adb",
        "-s",
        "localhost:5555",
        "shell",
        "dumpsys",
        "batterystats",
        "--charged",
        "--checkin",
    ]


def _terminate_process_group(proc):
    """Terminate and reap the subprocess group without raising on exit races."""
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.terminate()
            except OSError:
                pass
        end_grace = time.monotonic() + 0.15
        while proc.poll() is None and time.monotonic() < end_grace:
            time.sleep(0.01)
    # Always send SIGKILL to the process group in case a descendant kept pipes open.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def default_runner(cmd, timeout):
    if type(cmd) not in (list, tuple) or not cmd:
        return {"rc": None, "text": "", "err": "invalid command", "truncated": False}
    for arg in cmd:
        if type(arg) is not str or "\x00" in arg:
            return {"rc": None, "text": "", "err": "invalid command", "truncated": False}
    if not _is_positive_timeout(timeout):
        return {"rc": None, "text": "", "err": "invalid timeout", "truncated": False}
    try:
        proc = subprocess.Popen(
            list(cmd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        return {"rc": None, "text": "", "err": _sanitize_text(str(exc)).strip()[:200], "truncated": False}

    if proc.stdout is None or proc.stderr is None:
        _terminate_process_group(proc)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        return {"rc": None, "text": "", "err": "missing subprocess pipe", "truncated": False}

    out_chunks = []
    err_chunks = []
    out_bytes = 0
    err_bytes = 0
    err_read = 0
    total_bytes = 0
    truncated = False
    timed_out = False
    deadline = time.monotonic() + float(timeout)
    sel = selectors.DefaultSelector()
    try:
        out_fd = proc.stdout.fileno()
        err_fd = proc.stderr.fileno()
        os.set_blocking(out_fd, False)
        os.set_blocking(err_fd, False)
        sel.register(out_fd, selectors.EVENT_READ, "out")
        sel.register(err_fd, selectors.EVENT_READ, "err")
        stop = False
        while sel.get_map() and not stop:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                timed_out = True
                break
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(key.fd)
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                if key.data == "out":
                    room = MAX_DUMP_BYTES - out_bytes
                    if len(chunk) > room:
                        if room > 0:
                            out_chunks.append(chunk[:room])
                            out_bytes += room
                            total_bytes += room
                        truncated = True
                        stop = True
                        break
                    out_chunks.append(chunk)
                    out_bytes += len(chunk)
                    total_bytes += len(chunk)
                else:
                    err_read += len(chunk)
                    if err_bytes < MAX_ERR_BYTES:
                        take = chunk[: MAX_ERR_BYTES - err_bytes]
                        err_chunks.append(take)
                        err_bytes += len(take)
                    total_bytes += len(chunk)
                    if err_read > MAX_ERR_READ_BYTES or total_bytes > MAX_COMBINED_BYTES:
                        truncated = True
                        stop = True
                        break
        if not timed_out and not truncated:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        sel.close()
        if timed_out or truncated or proc.poll() is None:
            _terminate_process_group(proc)
        proc.stdout.close()
        proc.stderr.close()

    if timed_out:
        return {"rc": None, "text": "", "err": "timeout", "truncated": False}
    err_text = _sanitize_text(b"".join(err_chunks).decode("utf-8", "replace")).strip()[:400]
    return {
        "rc": proc.returncode,
        "text": b"".join(out_chunks).decode("utf-8", "replace"),
        "err": err_text,
        "truncated": truncated,
    }


def _ints(fields):
    out = []
    for field in fields:
        val = _strict_int_str(field)
        if val is None:
            return None
        out.append(val)
    return out


def _parse_wl(rest):
    # name, full ms, f, full n, partial ms, p, partial n, window ms, w, window n.
    # The name is everything before those nine tail fields, so a comma in it survives.
    if len(rest) < 10 or rest[-8] != "f" or rest[-5] != "p" or rest[-2] != "w":
        return None
    full_ms = _strict_int_str(rest[-9])
    full_n = _strict_int_str(rest[-7])
    partial_ms = _strict_int_str(rest[-6])
    partial_n = _strict_int_str(rest[-4])
    window_ms = _strict_int_str(rest[-3])
    window_n = _strict_int_str(rest[-1])
    if (
        full_ms is None
        or full_n is None
        or partial_ms is None
        or partial_n is None
        or window_ms is None
        or window_n is None
    ):
        return None
    return {
        "name": _sanitize_text(",".join(rest[:-9])),
        "full_ms": full_ms,
        "full_n": full_n,
        "partial_ms": partial_ms,
        "partial_n": partial_n,
        "window_ms": window_ms,
        "window_n": window_n,
    }


def _parse_job(rest):
    if len(rest) < 3:
        return None
    time_ms = _strict_int_str(rest[-2])
    count = _strict_int_str(rest[-1])
    if time_ms is None or count is None:
        return None
    return {"name": _sanitize_text(",".join(rest[:-2])), "time_ms": time_ms, "count": count}


def _blank_uid():
    return {
        "pkgs": [],
        "mah": None,
        "mah_parts": {},
        "wakelocks": [],
        "cpu_user_ms": 0,
        "cpu_system_ms": 0,
        "procs": [],
        "net": None,
        "jobs": [],
    }


def parse_checkin(text):
    """Parse ``dumpsys batterystats --checkin``. Unknown sections are ignored."""
    if type(text) is not str:
        text = ""
    uid_map = {}
    uid_seen = {}
    uids = {}
    device_power = {}
    version = None
    capacity = None
    computed = None
    discharge = None

    def uid_row(uid):
        row = uids.get(uid)
        if row is None:
            row = _blank_uid()
            uids[uid] = row
        return row

    for line in _iter_lf_lines(text):
        parts = line.split(",")
        if len(parts) < 5:
            continue
        line_uid = _strict_int_str(parts[1])
        if line_uid is None:
            continue
        mode, section = parts[2], parts[3]
        rest = parts[4:]
        if section == "vers" and line_uid == 0:
            version = _sanitize_text(",".join(rest[:6]))
            continue
        if section == "uid" and len(rest) >= 2:
            mapped = _strict_int_str(rest[0])
            if mapped is None:
                continue
            pkg = _sanitize_text(rest[1])
            seen_pkgs = uid_seen.get(mapped)
            if seen_pkgs is None:
                seen_pkgs = set()
                uid_seen[mapped] = seen_pkgs
                uid_map[mapped] = []
            if pkg not in seen_pkgs:
                seen_pkgs.add(pkg)
                uid_map[mapped].append(pkg)
            continue
        if mode != "l":
            continue
        if section == "pws" and line_uid == 0 and rest:
            cap = _strict_float_str(rest[0])
            if cap is not None:
                capacity = cap
                computed = _strict_float_str(rest[1]) if len(rest) > 1 else None
            continue
        if section == "dc" and line_uid == 0:
            discharge = _ints(rest)
            continue
        if section == "pwi" and len(rest) >= 2:
            mah = _strict_float_str(rest[1])
            if mah is None:
                continue
            key = _sanitize_text(rest[0])
            if line_uid == 0:
                device_power[key] = mah
            else:
                uid_row(line_uid)["mah_parts"][key] = mah
            continue
        if section == "wl":
            parsed = _parse_wl(rest)
            if parsed:
                uid_row(line_uid)["wakelocks"].append(parsed)
            continue
        if section == "nt":
            nums = _ints(rest[:10])
            if nums and len(nums) >= 4:
                net = {
                    "mobile_rx": nums[0],
                    "mobile_tx": nums[1],
                    "wifi_rx": nums[2],
                    "wifi_tx": nums[3],
                }
                if len(nums) >= 9:
                    net["mobile_active_ms"] = nums[8]
                uid_row(line_uid)["net"] = net
            continue
        if section == "pr" and rest:
            nums = _ints(rest[1:])
            if not nums:
                continue
            row = uid_row(line_uid)
            row["cpu_user_ms"] += nums[0]
            sys_ms = nums[1] if len(nums) > 1 else 0
            row["cpu_system_ms"] += sys_ms
            row["procs"].append({"name": _sanitize_text(rest[0]), "user_ms": nums[0], "system_ms": sys_ms})
            continue
        if section == "jb":
            parsed = _parse_job(rest)
            if parsed:
                uid_row(line_uid)["jobs"].append(parsed)

    for uid, pkgs in uid_map.items():
        uid_row(uid)["pkgs"] = pkgs
    for row in uids.values():
        parts = row["mah_parts"]
        if "uid" in parts:
            row["mah"] = parts.pop("uid")
        elif parts:
            total = sum(parts.values())
            row["mah"] = total if math.isfinite(total) else None
            row["mah_is_sum"] = True
        row["wakelocks"].sort(key=lambda w: w["partial_ms"] + w["full_ms"], reverse=True)
        row["procs"].sort(key=lambda p: p["user_ms"] + p["system_ms"], reverse=True)
        row["jobs"].sort(key=lambda j: j["time_ms"], reverse=True)
    return {
        "kind": "checkin",
        "checkin_version": version,
        "capacity_mah": capacity,
        "computed_drain_mah": computed,
        "discharge": discharge,
        "device_power_mah": device_power,
        "uids": uids,
        "parsed": version is not None or bool(uids) or bool(device_power),
    }


def _parse_named_power(line):
    name, sep, rest = line.partition(":")
    if not sep:
        return None
    name = name.strip()
    if not name or not name[0].isascii() or not name[0].isalpha():
        return None
    if not all(ch.isascii() and (ch.isalpha() or ch == " ") for ch in name):
        return None
    val = _strict_float_str(rest)
    if val is None:
        return None
    return name, val


def parse_human(text):
    """Fallback when a device prints the prose report instead of checkin.

    Uid rows are kept only when they name a package. The prose sections do
    not reliably put the package on the ``Uid u0aN`` line; checkin does.
    """
    if type(text) is not str:
        text = ""
    device_power = {}
    uids = {}
    capacity = None
    computed = None
    actual = None
    in_power = False
    for raw in _iter_lf_lines(text):
        line = raw.strip()
        if line.startswith("Estimated power use"):
            in_power = True
            continue
        if not in_power:
            continue
        if not line:
            in_power = False
            continue
        cap = _CAPACITY.search(line)
        if cap:
            cap_val = _strict_float_str(cap.group(1))
            if cap_val is not None:
                capacity = cap_val
            comp = _COMPUTED.search(line)
            if comp:
                comp_val = _strict_float_str(comp.group(1))
                if comp_val is not None:
                    computed = comp_val
            act = _ACTUAL.search(line)
            if act:
                actual = _sanitize_text(act.group(1).strip())
            continue
        uid_match = _UID_LINE.match(line)
        if uid_match:
            pkg = uid_match.group(3)
            if not pkg:
                continue
            mah = _strict_float_str(uid_match.group(2))
            if mah is not None:
                uids[_sanitize_text(pkg)] = mah
            continue
        named = _parse_named_power(line)
        if named is not None and named[0] not in ("Capacity", "Uid"):
            device_power[_sanitize_text(named[0])] = named[1]
    return {
        "kind": "human",
        "checkin_version": None,
        "capacity_mah": capacity,
        "computed_drain_mah": computed,
        "actual_drain": actual,
        "discharge": None,
        "device_power_mah": device_power,
        "pkg_mah": uids,
        "parsed": capacity is not None or bool(uids) or bool(device_power),
    }


def parse_batterystats(text):
    if type(text) is not str:
        return parse_checkin("")
    if ",pwi," in text or ",vers," in text:
        return parse_checkin(text)
    human = parse_human(text)
    if human["parsed"]:
        return human
    return parse_checkin(text)


def _counter_delta(old, new):
    if old is None or new is None:
        return None, False
    if not _is_bounded_number(old) or not _is_bounded_number(new):
        return None, False
    old_n = float(old)
    new_n = float(new)
    if new_n + 1e-6 < old_n:
        return None, True
    delta = new_n - old_n
    if not math.isfinite(delta):
        return None, False
    return delta, False


def parse_proc_stat(text):
    """utime, stime, starttime from a ``/proc/<pid>/stat`` line. Ticks, not ms."""
    if type(text) is not str:
        return None
    close = text.rfind(")")
    if close < 0:
        return None
    fields = text[close + 1 :].split()
    if len(fields) < 20:
        return None
    utime = _strict_int_str(fields[11])
    stime = _strict_int_str(fields[12])
    starttime = _strict_int_str(fields[19])
    if utime is None or stime is None or starttime is None:
        return None
    return utime, stime, starttime


def scan_procs(proc_root):
    found = []
    try:
        proc_root = _validate_path(proc_root, "proc_root")
        names = os.listdir(proc_root)
    except (OSError, ValueError):
        return found
    for name in names:
        if not name.isascii() or not name.isdigit():
            continue
        pid = _strict_int_str(name)
        if pid is None or pid <= 0:
            continue
        base = os.path.join(proc_root, name)
        try:
            stat_text = _read_file_bounded(os.path.join(base, "stat"), MAX_PROC_FILE_BYTES, check_st_size=False).decode(
                "utf-8", "replace"
            )
        except (OSError, ValueError):
            continue
        parsed = parse_proc_stat(stat_text)
        if parsed is None:
            continue
        utime, stime, starttime = parsed
        try:
            raw_cmd = _read_file_bounded(os.path.join(base, "cmdline"), MAX_PROC_FILE_BYTES, check_st_size=False)
            cmd = raw_cmd.replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except (OSError, ValueError):
            cmd = ""
        if not cmd:
            cmd = text_comm(os.path.join(base, "stat"))
        found.append(
            {
                "pid": pid,
                "start": starttime,
                "cpu_ticks": utime + stime,
                "cmd": _sanitize_text(cmd)[:180],
            }
        )
    return found


def proc_cmd_name(cmd):
    if type(cmd) is not str:
        return ""
    first = cmd.split(" ", 1)[0]
    return first.rsplit("/", 1)[-1]


def select_procs(procs):
    """Busiest processes, then any CFEngine daemon the top list missed."""
    ranked = sorted(procs, key=lambda p: p["cpu_ticks"], reverse=True)
    top = ranked[:PROC_TOP_N]
    seen = {p["pid"] for p in top}
    extra = [p for p in ranked if p["pid"] not in seen and proc_cmd_name(p["cmd"]) in CFENGINE_CMDS]
    return top + extra


def text_comm(stat_path):
    try:
        text = _read_file_bounded(stat_path, MAX_PROC_FILE_BYTES, check_st_size=False).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""
    open_at = text.find("(")
    close = text.rfind(")")
    if open_at < 0 or close < open_at:
        return ""
    return _sanitize_text(text[open_at + 1 : close])[:180]


def proc_delta(previous, procs):
    """Sum of tick increases for pid+starttime pairs that are still running."""
    total = 0
    used = False
    prev = previous if type(previous) is dict else {}
    for proc in procs:
        key = "%s:%s" % (proc["pid"], proc["start"])
        old_n = _exact_int_value(prev.get(key))
        if old_n is None:
            continue
        if proc["cpu_ticks"] >= old_n:
            total += proc["cpu_ticks"] - old_n
            used = True
    return total if used else None


def _read_gauge(root, now):
    status = _load_json_dict(_status_path(root), MAX_STATUS_BYTES)
    if not status:
        return {}
    gauge = {}
    for key in ("pct", "status", "plugged"):
        if key in status:
            val = status[key]
            gauge[key] = _sanitize_text(val) if type(val) is str else val
    for key in _GAUGE_KEYS:
        val = status.get(key)
        if val is not None:
            gauge[key] = _sanitize_text(val) if type(val) is str else val
    ts = _exact_int_value(status.get("ts"), max_abs=10**15)
    if ts is not None:
        gauge["status_ts"] = ts
        if now - ts > 1200:
            gauge["stale"] = True
    return gauge


def _boot_id(path):
    try:
        raw = _read_file_bounded(path, MAX_BOOT_ID_BYTES, check_st_size=False)
        return _sanitize_text(raw.decode("utf-8", "replace").strip())[:80]
    except (OSError, ValueError):
        return ""


def _tracked_rows(parsed, previous_uids):
    rows = []
    seen = set()
    if parsed.get("kind") == "human":
        for pkg, mah in sorted(parsed.get("pkg_mah", {}).items()):
            if pkg not in TRACKED_PACKAGES:
                continue
            rows.append(_omit({"pkg": pkg, "mah": mah}))
        return rows, {}
    baselines = {}
    prev_map = previous_uids if type(previous_uids) is dict else {}
    for uid, src in parsed.get("uids", {}).items():
        pkgs = [pkg for pkg in src.get("pkgs", []) if pkg in TRACKED_PACKAGES]
        if not pkgs:
            continue
        shared = len(pkgs) > 1
        partial_ms = sum(w["partial_ms"] for w in src["wakelocks"])
        full_ms = sum(w["full_ms"] for w in src["wakelocks"])
        net = src.get("net") or {}
        base = {
            "mah": src.get("mah"),
            "cpu_user_ms": src.get("cpu_user_ms") or 0,
            "cpu_system_ms": src.get("cpu_system_ms") or 0,
            "wakelock_partial_ms": partial_ms,
            "wifi_rx": net.get("wifi_rx"),
            "wifi_tx": net.get("wifi_tx"),
            "mobile_rx": net.get("mobile_rx"),
            "mobile_tx": net.get("mobile_tx"),
        }
        if uid not in seen:
            seen.add(uid)
            baselines[str(uid)] = base
        raw_prev = prev_map.get(str(uid))
        prev = raw_prev if type(raw_prev) is dict else {}
        reset = False
        deltas = {}
        for key, value in base.items():
            delta, went_back = _counter_delta(prev.get(key), value)
            if went_back:
                reset = True
            elif delta is not None and key in prev:
                deltas["d_" + key] = delta
        if reset:
            deltas = {"window_reset": True}
        omitted_wl = max(0, len(src["wakelocks"]) - CHILD_TOP_N)
        wakelocks = [
            _omit(
                {
                    "name": w["name"],
                    "partial_ms": w["partial_ms"],
                    "partial_n": w["partial_n"],
                    "full_ms": w["full_ms"],
                    "full_n": w["full_n"],
                }
            )
            for w in src["wakelocks"][:CHILD_TOP_N]
            if w["partial_ms"] or w["full_ms"]
        ]
        for pkg in pkgs:
            row = {
                "pkg": pkg,
                "uid": uid,
                "mah": src.get("mah"),
                "mah_is_sum": True if src.get("mah_is_sum") else None,
                "mah_parts": src.get("mah_parts") or None,
                "cpu_user_ms": src.get("cpu_user_ms") or 0,
                "cpu_system_ms": src.get("cpu_system_ms") or 0,
                "wakelock_partial_ms": partial_ms,
                "wakelock_full_ms": full_ms,
                "wakelocks": wakelocks,
                "wakelocks_omitted": omitted_wl or None,
                "net": net or None,
                "jobs": src["jobs"][:CHILD_TOP_N],
                "procs": src["procs"][:CHILD_TOP_N],
                "shared_uid": True if shared else None,
            }
            row.update(deltas)
            rows.append(_omit(row))
    rows.sort(key=lambda r: (r.get("pkg", ""), r.get("uid", 0)))
    return rows, baselines


def _tracked_mah(rows):
    seen = set()
    total = 0.0
    any_mah = False
    for row in rows:
        uid = row.get("uid")
        mah = row.get("mah")
        if mah is None or not _is_bounded_number(mah) or uid in seen:
            continue
        if uid is None:
            # Human fallback has no uid; each package row is its own total.
            seen.add(row.get("pkg"))
        else:
            seen.add(uid)
        total += float(mah)
        any_mah = True
    return total if any_mah and math.isfinite(total) else None


def _uid_due(state, now, force, interval):
    if force:
        return True
    raw_last = state.get("uid_ts")
    last = float(raw_last) if _is_bounded_number(raw_last, limit=10**15) else 0.0
    return last <= 0 or now - last >= interval


def record(
    root, now, force=False, runner=None, proc_root="/proc", boot_id_path="/proc/sys/kernel/random/boot_id", environ=None
):
    """Take one sample. Returns the object written, or None when nothing was due.

    The boot loop only calls this when ``fork_due`` is true, so a normal call
    always writes a process sample. ``force`` also takes the batterystats dump.
    """
    environ = os.environ if environ is None else environ
    root = _validate_path(root, "root")
    if not _is_bounded_number(now, limit=10**15):
        raise ValueError("invalid timestamp")
    now_i = int(now)
    state = load_state(_state_path(root))
    boot = _boot_id(boot_id_path)
    procs = scan_procs(proc_root)
    # pid+starttime is only meaningful inside one boot. A missing boot id
    # (or a new one) drops the previous process table instead of inventing a delta.
    if not boot or (state.get("boot_id") and boot != state.get("boot_id")):
        previous_procs = {}
    else:
        previous_procs = state.get("procs")
    delta_ticks = proc_delta(previous_procs, procs)
    top = select_procs(procs)
    gauge = _read_gauge(root, now_i)
    sample = {
        "v": SCHEMA_VERSION,
        "kind": "proc",
        "ts": now_i,
        "boot_id": boot or None,
        "gauge": gauge or None,
        "n_procs": len(procs),
        "d_cpu_ticks": delta_ticks,
        "procs": [{"pid": p["pid"], "cpu_ticks": p["cpu_ticks"], "cmd": p["cmd"]} for p in top],
    }
    prev_charge = _exact_int_value(state.get("charge_counter"))
    charge = _exact_int_value(gauge.get("charge_counter")) if gauge else None
    if prev_charge is not None and charge is not None:
        sample["d_charge_uah"] = charge - prev_charge

    want_uid = _uid_due(state, now_i, force, uid_interval_sec(environ))
    raw_uids = state.get("uids")
    baselines = raw_uids if type(raw_uids) is dict else {}
    if want_uid and no_local_adb(root, environ):
        sample["uid_skipped"] = "no_local_adb"
        # Remember the skip so a Fire OS device (no loopback adb) does not
        # keep looking due on every fork. A manual ``now`` still reports it.
        if not force:
            state["uid_ts"] = now_i
    elif want_uid:
        timeout = dump_timeout_sec(environ)
        cmd = dumpsys_command(timeout)
        ran = (runner or default_runner)(cmd, timeout + 5)
        text = ran.get("text") if type(ran) is dict and type(ran.get("text")) is str else ""
        rc = ran.get("rc") if type(ran) is dict else None
        if rc != 0 or not text.strip():
            err = ran.get("err") if type(ran) is dict and ran.get("err") else ("rc %s" % rc)
            sample["uid_error"] = _sanitize_text(str(err))[:200]
            state["uid_ts"] = now_i + UID_RETRY_SEC - uid_interval_sec(environ)
        else:
            parsed = parse_batterystats(text)
            if not parsed.get("parsed"):
                sample["uid_error"] = "unparsed"
                state["uid_ts"] = now_i + UID_RETRY_SEC - uid_interval_sec(environ)
            else:
                rows, new_bases = _tracked_rows(parsed, baselines)
                sample["kind"] = "uid"
                sample["uid_source"] = parsed.get("kind")
                sample["since"] = "charged"
                sample["checkin_version"] = parsed.get("checkin_version")
                sample["capacity_mah"] = parsed.get("capacity_mah")
                sample["computed_drain_mah"] = parsed.get("computed_drain_mah")
                sample["actual_drain"] = parsed.get("actual_drain")
                sample["discharge"] = parsed.get("discharge")
                sample["device_power_mah"] = parsed.get("device_power_mah") or None
                sample["packages"] = rows
                sample["tracked_mah"] = _tracked_mah(rows)
                # A truncated dump omits later UIDs, so it must not become the
                # baseline, but it also must not be retried every proc interval.
                state["uid_ts"] = now_i
                if ran.get("truncated"):
                    sample["uid_partial"] = True
                elif new_bases:
                    state["uids"] = new_bases
                elif parsed.get("kind") == "checkin":
                    state["uids"] = {}

    sample = _omit(sample)
    append_log(_log_path(root), sample)
    state["proc_ts"] = now_i
    state["attempt_ts"] = now_i
    state["boot_id"] = boot
    state["procs"] = {"%s:%s" % (p["pid"], p["start"]): p["cpu_ticks"] for p in procs}
    if charge is not None:
        state["charge_counter"] = charge
    save_state(_state_path(root), state)
    return sample


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv not in ([], ["record"], ["now"]):
        sys.stderr.write("usage: stayturgid_battery_use.py [now]\n")
        return 2
    try:
        root = default_root()
    except Exception as exc:
        sys.stderr.write("battery-use root error: %s\n" % _sanitize_text("%s: %s" % (type(exc).__name__, exc))[:200])
        return 1
    try:
        record(root, time.time(), force=(argv == ["now"]))
    except Exception as exc:
        try:
            append_log(
                _log_path(root),
                _omit(
                    {
                        "v": SCHEMA_VERSION,
                        "kind": "error",
                        "ts": int(time.time()),
                        "error": _sanitize_text("%s: %s" % (type(exc).__name__, exc))[:200],
                    }
                ),
            )
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
