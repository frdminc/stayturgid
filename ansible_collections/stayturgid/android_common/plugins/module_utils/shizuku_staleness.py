# -*- coding: utf-8 -*-
"""Is the running Shizuku server older than the installed Shizuku APK?

`adb install -r` replaces the APK and kills the app's own processes, but the
server runs as uid shell and survives, still executing the old code. A new
server-side rule is then silently not in force (2026-10-04: p7a and t2 ran an
r2785 server for hours under an r2787 APK). The server is *stale* when it
started before the package's lastUpdateTime.

One probe, run as uid shell in a single `adb shell` call, measures both sides
on the phone's own clock and prints the verdict, so every consumer applies the
same rule:

- shizuku_start (deploy) restarts a stale server;
- device/termux/py/stayturgid_repair.py carries a byte-identical copy of the
  probe (it runs on the phone, where this collection is not installed);
- control/lib/fleet_health.py runs it inside HEALTH_GATHER for Mac visibility.

Measurement choices:

- Server start = boot time + /proc/<pid>/stat field 22 (start, in clock ticks
  since boot). Boot time is `date +%s` minus /proc/uptime, both read in the
  same call. `stat -c %Y /proc/<pid>` is not used: procfs stamps an inode when
  it is first instantiated (first lookup, or again after cache eviction), not
  when the process started, so it can read hours late. toybox `ps -o ETIME`
  needs parsing of [[dd-]hh:]mm:ss and has only second-level wall precision
  anyway.
- Package update = `dumpsys package` lastUpdateTime, a local-time string,
  converted by the phone's own `date` so its timezone (and that date's DST)
  applies. `pm list packages` / `cmd package` expose no timestamp.
- USER_HZ is fixed at 100 by the arm/arm64 ABI; `getconf CLK_TCK` is still
  preferred where toybox has it.

Anything unreadable, and any timestamp later than the phone's own "now",
yields "unknown", which never triggers a restart.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import re
from typing import Dict, Match, Optional, Tuple

try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
        DEFAULT_MAX_LEN as _MAX_DIAG_LEN,
    )
    from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
        sanitize_diagnostic as _sanitize_diagnostic,
    )
except ImportError:
    import os
    import sys

    _mod_dir = os.path.dirname(os.path.abspath(__file__))
    if _mod_dir not in sys.path:
        sys.path.insert(0, _mod_dir)
    # Same names as the collection import above (non-collection load path); mypy
    # would flag the rebinding as no-redef.
    from diag_redact import (  # type: ignore[no-redef]
        DEFAULT_MAX_LEN as _MAX_DIAG_LEN,
    )
    from diag_redact import (  # type: ignore[no-redef]
        sanitize_diagnostic as _sanitize_diagnostic,
    )

SHIZUKU_PKG = "moe.shizuku.privileged.api"

# Covers the seconds-granularity of both clocks and the gap between reading
# uptime and date; small enough that a server started just before an install
# still counts as stale.
STALE_TOLERANCE_SEC = 30

STALE_YES = "yes"
STALE_NO = "no"
STALE_UNKNOWN = "unknown"

# One line, no single quotes: fleet_health embeds it in '...' for
# `adb shell`, and every caller sends it as one argv string to `sh -c`.
_PROBE_TEMPLATE = (
    'isnum() { case "$1" in ""|*[!0-9]*) return 1;; esac; return 0; }; '
    "now=$(date +%s); start=; upd=; "
    'p=$(pgrep -o -f "[s]hizuku_(plus_)?server"); '
    'if isnum "$p"; then '
    'ticks=$(cut -d " " -f 22 /proc/$p/stat 2>/dev/null); '
    "up=$(cat /proc/uptime 2>/dev/null); up=${up%%.*}; "
    'hz=$(getconf CLK_TCK 2>/dev/null); isnum "$hz" || hz=100; '
    'if isnum "$ticks" && isnum "$up" && isnum "$now" && [ "$hz" -gt 0 ]; then '
    "start=$((now - up + ticks / hz)); fi; "
    "fi; "
    't=$(dumpsys package @PKG@ 2>/dev/null | sed -n "s/^ *lastUpdateTime=//p" | head -n 1); '
    'if [ -n "$t" ]; then upd=$(date -d "$t" +%s 2>/dev/null || date -D "%Y-%m-%d %H:%M:%S" -d "$t" +%s 2>/dev/null); fi; '
    "v=unknown; "
    'if isnum "$start" && isnum "$upd" && isnum "$now" '
    '&& [ "$upd" -le $((now + @TOL@)) ] && [ "$start" -le $((now + @TOL@)) ]; then '
    'if [ $((start + @TOL@)) -lt "$upd" ]; then v=yes; else v=no; fi; '
    "fi; "
    'echo "shizuku_server_start=${start:-unknown}"; '
    'echo "shizuku_pkg_update=${upd:-unknown}"; '
    'echo "shizuku_server_stale=$v"'
)

_MAX_PKG_LEN = 255
_MAX_TOLERANCE_SEC = 86400
_MAX_EPOCH_DIGITS = 12
_MAX_EPOCH_SEC = 253402300799  # 9999-12-31T23:59:59Z
_MAX_OUTPUT_CHARS = 65536
_MAX_OUTPUT_LINES = 512

_KNOWN_KEYS = frozenset(("shizuku_server_start", "shizuku_pkg_update", "shizuku_server_stale"))
_CONFLICT = object()

_PKG_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z")
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_TEMPLATE_TOKEN_RE = re.compile(r"@(?:PKG|TOL)@")

_BIDI_CHARS = frozenset(
    (
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    )
)


def _has_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _has_bidi(text: str) -> bool:
    for ch in text:
        if ch in _BIDI_CHARS:
            return True
    return False


def _has_forbidden_control(text: str, allow_tabs: bool = False, allow_newlines: bool = False) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20:
            if allow_tabs and code == 0x09:
                continue
            if allow_newlines and code in (0x0A, 0x0D):
                continue
            return True
        if 0x7F <= code <= 0x9F:
            return True
    return False


_REDACTED = "[REDACTED]"
_MAX_PRE_SCAN_CHARS = 65536 + 4096
_AMZ_SIG_RE = re.compile(r"""(?i)(?<![A-Za-z0-9])x-amz-signature(?P<trail>\\"|["']?)(?P<sep>[ \t]*[:=][ \t]*)""")
_AUTH_NL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?:"
    r"(?P<bearer>Bearer)[ \t\r\n\u2028\u2029]+(?:(?P<tok>token)[ \t\r\n\u2028\u2029]+)?"
    r"|(?P<basic>Basic)[ \t\r\n\u2028\u2029]+"
    r")"
)
_AMZ_UNQUOTED_STOP = frozenset(" \t\r\n&;,}])\"'")
_AMZ_PLACEHOLDERS = frozenset(("", "[redacted]", "[redacted]...", "<redacted>", "***", "none", "null", "true", "false"))
_AMZ_ENV_PLACEHOLDER_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_.-]*\}")


def _is_amz_placeholder(raw: str) -> bool:
    s = raw.strip()
    return s.lower() in _AMZ_PLACEHOLDERS or _AMZ_ENV_PLACEHOLDER_RE.fullmatch(s) is not None


def _match_amz_open_quote(text: str, pos: int) -> Tuple[str, int]:
    if pos < len(text) and text[pos] in "\"'":
        return text[pos], pos + 1
    if pos + 1 < len(text) and text[pos : pos + 2] == r"\"":
        return r"\"", pos + 2
    return "", pos


def _scan_amz_quoted_end(text: str, start: int, quote: str) -> Tuple[int, bool]:
    i = start
    n = len(text)
    first_nl = -1
    if quote == r"\"":
        while i < n:
            ch = text[i]
            if ch in ("\r", "\n"):
                if first_nl == -1:
                    first_nl = i
                i += 1
                continue
            if ch == "\\":
                j = i
                while j < n and text[j] == "\\":
                    j += 1
                if j < n and text[j] == '"':
                    bs = j - i
                    if bs % 4 == 1:
                        return j - 1, True
                    if bs % 2 == 0:
                        return j, False
                    i = j + 1
                    continue
                i = j
                continue
            if ch == '"':
                return i, False
            i += 1
        return (first_nl if first_nl != -1 else i), False
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            if first_nl == -1:
                first_nl = i
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == quote:
            return i, True
        i += 1
    return (first_nl if first_nl != -1 else i), False


def _scan_amz_unquoted_end(text: str, start: int) -> int:
    rlen = len(_REDACTED)
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "[" and text[i : i + rlen].lower() == "[redacted]":
            i += rlen
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            m_env = _AMZ_ENV_PLACEHOLDER_RE.match(text, i)
            if m_env is not None:
                i = m_env.end()
                continue
        if ch in _AMZ_UNQUOTED_STOP:
            break
        i += 1
    return i


def _redact_amz_signature(text: str) -> str:
    out = []
    emit_pos = 0
    search_pos = 0
    n = len(text)
    while (m := _AMZ_SIG_RE.search(text, search_pos)) is not None:
        trail = m.group("trail")
        val_start = m.end()
        if val_start >= n:
            break
        if trail:
            j = m.start()
            while j > emit_pos and (text[j - 1].isalnum() or text[j - 1] in "_-"):
                j -= 1
            tlen = len(trail)
            if j - tlen < emit_pos or text[j - tlen : j] != trail:
                search_pos = val_start
                continue
        val_end_ws = val_start
        while val_end_ws < n and text[val_end_ws] in " \t":
            val_end_ws += 1
        if val_end_ws >= n:
            break
        out.append(text[emit_pos:val_end_ws])
        quote, q_start = _match_amz_open_quote(text, val_end_ws)
        if quote:
            val_end, closed = _scan_amz_quoted_end(text, q_start, quote)
            raw = text[q_start:val_end]
            repl = raw if _is_amz_placeholder(raw) else _REDACTED
            out.append(quote + repl + quote)
            emit_pos = val_end + (len(quote) if closed else 0)
            search_pos = emit_pos
            continue
        val_end = _scan_amz_unquoted_end(text, val_end_ws)
        raw = text[val_end_ws:val_end]
        out.append(raw if _is_amz_placeholder(raw) else _REDACTED)
        emit_pos = val_end
        search_pos = emit_pos
    if emit_pos == 0:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _collapse_auth_ws_match(m: Match[str]) -> str:
    bearer = m.group("bearer")
    if bearer is not None:
        tok = m.group("tok")
        return ("%s %s " % (bearer, tok)) if tok is not None else ("%s " % bearer)
    return "%s " % m.group("basic")


def _pre_redact_diag(text: str) -> str:
    lower = text.lower()
    if "bearer" in lower or "basic" in lower:
        text = _AUTH_NL_RE.sub(_collapse_auth_ws_match, text)
    if "x-amz-signature" in lower:
        text = _redact_amz_signature(text)
    return text


def _sanitize_diag(text: object, max_len: Optional[int] = _MAX_DIAG_LEN) -> str:
    """Delegate diagnostic sanitization and secret redaction to diag_redact."""
    if max_len is not None:
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
            raise ValueError("Invalid max_len: expected non-negative non-bool int")
        if max_len == 0:
            return ""
    if isinstance(text, str):
        if max_len is not None and len(text) > _MAX_PRE_SCAN_CHARS:
            raw_prefix = text[:_MAX_PRE_SCAN_CHARS]
            prepared = _pre_redact_diag(raw_prefix)
            sanitized_in: object = prepared if prepared != raw_prefix else text
        else:
            sanitized_in = _pre_redact_diag(text)
    else:
        sanitized_in = text
    result = _sanitize_diagnostic(sanitized_in, max_len=max_len)
    res_lower = result.lower()
    if "x-amz-signature" in res_lower:
        redacted = _redact_amz_signature(result)
        if redacted != result:
            return _sanitize_diagnostic(redacted, max_len=max_len)
    if "bearer" in res_lower or "basic" in res_lower:
        if not isinstance(text, str):
            return _sanitize_diagnostic(result, max_len=max_len)
        scan_text = text[:_MAX_PRE_SCAN_CHARS] if max_len is not None and len(text) > _MAX_PRE_SCAN_CHARS else text
        if _has_forbidden_control(scan_text, allow_tabs=True, allow_newlines=True) or _has_bidi(scan_text):
            return _sanitize_diagnostic(result, max_len=max_len)
    return result


def _validate_pkg(pkg: object) -> str:
    if not isinstance(pkg, str):
        raise ValueError("Invalid package name: expected str, got %s" % type(pkg).__name__)
    if (
        not pkg
        or len(pkg) > _MAX_PKG_LEN
        or _has_surrogate(pkg)
        or _has_bidi(pkg)
        or _has_forbidden_control(pkg)
        or _PKG_RE.fullmatch(pkg) is None
    ):
        raise ValueError("Invalid package name: %s" % _sanitize_diag(pkg, max_len=256))
    return pkg


def _validate_tolerance(tolerance: object) -> int:
    if isinstance(tolerance, bool) or not isinstance(tolerance, int):
        raise ValueError("Invalid tolerance: expected non-bool int, got %s" % type(tolerance).__name__)
    if tolerance < 0 or tolerance > _MAX_TOLERANCE_SEC:
        raise ValueError("Invalid tolerance: must be between 0 and %d, got %d" % (_MAX_TOLERANCE_SEC, tolerance))
    return tolerance


def staleness_probe(pkg: str = SHIZUKU_PKG, tolerance: int = STALE_TOLERANCE_SEC) -> str:
    """The device-side probe as one `adb shell` command string."""
    safe_pkg = _validate_pkg(pkg)
    safe_tol = str(_validate_tolerance(tolerance))
    values = {"@PKG@": safe_pkg, "@TOL@": safe_tol}
    return _TEMPLATE_TOKEN_RE.sub(lambda m: values[m.group(0)], _PROBE_TEMPLATE)


def _epoch(raw: object) -> Optional[int]:
    if not isinstance(raw, str) or not raw or len(raw) > _MAX_EPOCH_DIGITS:
        return None
    if _ASCII_DIGITS_RE.fullmatch(raw) is None:
        return None
    value = int(raw)
    if value > _MAX_EPOCH_SEC:
        return None
    return value


def _unknown_staleness() -> Dict[str, object]:
    return {
        "stale": STALE_UNKNOWN,
        "server_start": None,
        "package_updated": None,
    }


def parse_staleness(output: Optional[str]) -> Dict[str, object]:
    """Probe output -> {"stale": yes|no|unknown, "server_start": int|None, "package_updated": int|None}."""
    if not isinstance(output, str) or not output:
        return _unknown_staleness()
    if len(output) > _MAX_OUTPUT_CHARS:
        return _unknown_staleness()
    if _has_surrogate(output) or _has_bidi(output) or "\x00" in output:
        return _unknown_staleness()
    normalized = output.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if len(lines) > _MAX_OUTPUT_LINES:
        return _unknown_staleness()
    fields: Dict[str, object] = {}
    for line in lines:
        if _has_forbidden_control(line, allow_tabs=True):
            continue
        key, sep, value = line.strip().partition("=")
        if not sep or key not in _KNOWN_KEYS:
            continue
        if key in fields:
            fields[key] = _CONFLICT
        else:
            fields[key] = value.strip()
    stale = fields.get("shizuku_server_stale")
    if stale not in (STALE_YES, STALE_NO):
        stale = STALE_UNKNOWN
    return {
        "stale": stale,
        "server_start": _epoch(fields.get("shizuku_server_start")),
        "package_updated": _epoch(fields.get("shizuku_pkg_update")),
    }
