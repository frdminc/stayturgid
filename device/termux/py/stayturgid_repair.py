#!/data/data/com.termux/files/usr/bin/python
# @heals: SSHD-RUNNING PORT5555-OPEN SHIZUKU-HEADLESS MIRROR-PINNED PATH-CLEAN ET-CONFIG OS-RELEASE PKG-UPGRADE SHIZUKU-PROFILE DEVICE-JSON ENV-FILE TAILSCALE-VPN TAILSCALE-ALWAYSON SHIZUKU-SERVER-CURRENT
"""stayturgid-repair.py — Termux-side self-heal (deployed as ~/stayturgid_repair.py,
reached via the ~/stayturgid_repair.py compat shim).

Unit-tested via tests/test-unit.sh (repair_suite). The ~/stayturgid_repair.py
shim keeps RUN_COMMAND / boot-loop / repair-bridge callers unchanged.

Uses Shizuku's shell-privileged adbd on localhost:5555 (uid 2000) for
privileged checks/repairs. Exit 0 = healthy after repair; 1 = a subsystem
still down (needs native-agent catastrophic repair, or physical/USB
recovery). Prints one STATUS line.
"""

import base64
import datetime
import errno
import fcntl
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from urllib.parse import unquote

# Syslog-style severity levels
EMERG, ALERT, CRIT, ERR, WARNING, NOTICE, INFO, DEBUG = range(8)
_SEV_LABEL = {
    EMERG: "EMERG",
    ALERT: "ALERT",
    CRIT: "CRIT",
    ERR: "ERR",
    WARNING: "WARNING",
    NOTICE: "NOTICE",
    INFO: "INFO",
    DEBUG: "DEBUG",
}

_MAX_LOG_READ_BYTES = 8 * 1024 * 1024
_MAX_JSON_BYTES = 1024 * 1024
_MAX_JSON_NODES = 10_000
_MAX_JSON_DEPTH = 32
_MAX_CONFIG_BYTES = 1024 * 1024
_MAX_SMALL_FILE_BYTES = 4096
_MAX_SANITIZE_CHARS = 65_536
_MAX_HOSTNAME_CHARS = 128
_JSON_MAX_STR_DIGITS = 4300
_PRIVATE_FILE_MODE = 0o600
_PRIVATE_DIR_MODE = 0o700
_PUBLIC_FILE_MODE = 0o644
_LOCKFILE_MODE = 0o600
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_MACOS_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})
_PID_RE = re.compile(r"\A[1-9][0-9]*\Z")
_SHELL_UNSAFE_PATH_CHARS = frozenset('"`$\\;\n\r\t')
_REDACT_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"((?:proxy-)?authorization\s{0,16}:\s{0,16})"
    r"(?:"
    r"((?:bearer|basic|token|digest|apikey|oauth|mac|bot|ssws|negotiate|ntlm|hmac|hawk|sharedkey|aws4-hmac-sha256)\s{1,16})"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"
    r"|"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"
    r"(?:\s{1,16}[^\s,;\"':=]+={0,2}(?=[\s,;\"']|\Z))?"
    r")"
)
_REDACT_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(bearer\s{1,16})[A-Za-z0-9._~+/=-]+")
_REDACT_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"(?:gh[pousr]_[A-Za-z0-9]{10,})"
    r"|(?:github_pat_[A-Za-z0-9_]{10,})"
    r"|(?:tskey-[A-Za-z0-9_-]{8,})"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|(?:xox[baprs]-[A-Za-z0-9-]{8,})"
    r"|(?:AIza[0-9A-Za-z_-]{20,})"
    r"|(?:sk-[A-Za-z0-9_-]{16,})"
    r")"
)
_REDACT_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|client[_-]?secret|cookie|set-cookie)"
    r"(\s{0,16}[:=]\s{0,16})"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)
_URL_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_URL_STOP_CHARS = frozenset(" \t\r\n'\"<>()[]{}`,;")
_HOST_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-")
_SENSITIVE_FRAGMENT_RE = re.compile(
    r"(?i)(?:access|id|refresh|auth|api|client|session|private|csrf|xsrf|bearer|oauth|passwd|password|pwd|secret|token|key|sig|signature|code|jwt|cookie|credential)"
)
_LEGACY_ET_HEADER = "# MacBook Air via Tailscale"
_LEGACY_ET_FOOTER_RE = re.compile(r"^    IdentitiesOnly yes[ \t]*\r?\n?$")
_PEM_BEGIN_MARKER = "-----BEGIN "
_PEM_PRIVATE_KEY_TAG = "PRIVATE KEY-----"
_PEM_END_PREFIX = "-----END "
_PEM_END_SUFFIX = "-----"
_OPEN_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_OPEN_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _is_strict_int(value):
    return type(value) is int


def _is_rc_ok(rc):
    return type(rc) is int and rc == 0


def _has_forbidden_chars(text, allow_newlines_tabs=False):
    for ch in text:
        if allow_newlines_tabs and ch in ("\n", "\t"):
            continue
        if ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _is_nonempty_clean_str(value, max_chars=None):
    if type(value) is not str or not value or not value.strip():
        return False
    if max_chars is not None and len(value) > max_chars:
        return False
    return not _has_forbidden_chars(value)


def _validate_path_string(value, label="path", reject_tilde=False):
    if type(value) is not str:
        raise ValueError("%s must be a string" % label)
    if not value or value != value.strip():
        raise ValueError("%s must be non-empty without surrounding whitespace" % label)
    if _has_forbidden_chars(value):
        raise ValueError("%s contains forbidden control or Unicode characters" % label)
    parts = value.split("/")
    if reject_tilde and (value.startswith("~") or any(part.startswith("~") for part in parts)):
        raise ValueError("%s must not contain unexpanded tilde segments" % label)
    if not os.path.isabs(value):
        raise ValueError("%s must be an absolute path" % label)
    if ".." in parts:
        raise ValueError("%s must not contain '..' traversal segments" % label)
    return value


def _validate_home_value(value):
    return _validate_path_string(value, label="HOME", reject_tilde=True)


def _resolve_home(env=None):
    source = os.environ if env is None else env
    if "HOME" in source:
        return _validate_home_value(source["HOME"])
    try:
        fallback = str(Path.home())
    except (OSError, RuntimeError) as exc:
        raise ValueError("cannot resolve HOME from Path.home()") from exc
    return _validate_home_value(fallback)


def _resolve_optional_path_env(name, default, env=None):
    source = os.environ if env is None else env
    if name not in source:
        return _validate_path_string(default, label=name, reject_tilde=True)
    return _validate_path_string(source[name], label=name, reject_tilde=True)


def _strip_ansi_linear(text):
    if "\x1b" not in text and not any(0x80 <= ord(ch) <= 0x9F for ch in text):
        return text
    out = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            nxt_code = ord(nxt)
            if nxt == "]":
                end = n
                for term in ("\x07", "\x1b\\", "\x9c"):
                    pos = text.find(term, i + 2)
                    if pos != -1:
                        cand = pos + len(term)
                        if cand < end:
                            end = cand
                i = end
                continue
            if nxt in ("P", "X", "^", "_"):
                end = n
                for term in ("\x1b\\", "\x9c"):
                    pos = text.find(term, i + 2)
                    if pos != -1:
                        cand = pos + len(term)
                        if cand < end:
                            end = cand
                i = end
                continue
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if 0x20 <= nxt_code <= 0x2E:
                j = i + 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if 0x30 <= nxt_code <= 0x7E:
                i += 2
                continue
            i += 1
            continue
        if code == 0x9D:
            end = n
            for term in ("\x07", "\x1b\\", "\x9c"):
                pos = text.find(term, i + 1)
                if pos != -1:
                    cand = pos + len(term)
                    if cand < end:
                        end = cand
            i = end
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):
            end = n
            for term in ("\x1b\\", "\x9c"):
                pos = text.find(term, i + 1)
                if pos != -1:
                    cand = pos + len(term)
                    if cand < end:
                        end = cand
            i = end
            continue
        if code == 0x9B:
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue
        if 0x80 <= code <= 0x9F:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scrub_pem_blocks(text):
    if _PEM_BEGIN_MARKER not in text:
        return text
    out = []
    pos = 0
    n = len(text)
    begin_len = len(_PEM_BEGIN_MARKER)
    end_prefix_len = len(_PEM_END_PREFIX)
    end_suffix_len = len(_PEM_END_SUFFIX)
    while pos < n:
        start = text.find(_PEM_BEGIN_MARKER, pos)
        if start == -1:
            out.append(text[pos:])
            break
        scan_start = start + begin_len
        scan_limit = min(n, start + 128)
        line_end = text.find("\n", scan_start, scan_limit)
        close_pos = text.find(_PEM_END_SUFFIX, scan_start, scan_limit)
        if close_pos != -1 and (line_end == -1 or close_pos < line_end):
            header_end = close_pos + end_suffix_len
        elif line_end != -1:
            header_end = line_end
        else:
            header_end = scan_limit
        header = text[start:header_end]
        if _PEM_PRIVATE_KEY_TAG not in header:
            out.append(text[pos:scan_start])
            pos = scan_start
            continue
        out.append(text[pos:start])
        out.append("[REDACTED_PRIVATE_KEY]")
        end_start = text.find(_PEM_END_PREFIX, header_end)
        if end_start == -1:
            pos = n
            break
        end_close = text.find(_PEM_END_SUFFIX, end_start + end_prefix_len)
        if end_close == -1:
            pos = n
            break
        pos = end_close + end_suffix_len
    return "".join(out)


def _neutralize_controls(text):
    out = []
    for ch in text:
        if ch in ("\r", "\n", "\t"):
            out.append(" ")
        elif ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            continue
        else:
            out.append(ch)
    return "".join(out)


def _is_valid_port(port_str):
    if not port_str or len(port_str) > 5 or not (port_str.isascii() and port_str.isdigit()):
        return False
    if port_str.startswith("0"):
        return False
    return 1 <= int(port_str) <= 65535


def _is_valid_ipv6_inner(inner):
    if not inner or len(inner) > 64 or ":" not in inner or any(ch.isspace() for ch in inner):
        return False
    try:
        ipaddress.IPv6Address(inner)
        return True
    except ValueError:
        return False


def _is_valid_ipv4(host):
    if not host or len(host) > 15:
        return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def _is_valid_hostname_like(host):
    if not host or len(host) > 253 or host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    if not all(ch in _HOST_CHARS for ch in host):
        return False
    return all(lbl and not lbl.startswith("-") and not lbl.endswith("-") for lbl in host.split("."))


def _split_host_and_port(hostport):
    if hostport.startswith("["):
        close_idx = hostport.find("]")
        if close_idx <= 1 or not _is_valid_ipv6_inner(hostport[1:close_idx]):
            return None, None, False
        host = hostport[: close_idx + 1]
        after = hostport[close_idx + 1 :]
        if not after:
            return host, None, True
        if after.startswith(":"):
            port = after[1:]
            return host, port, _is_valid_port(port)
        return None, None, False
    if ":" in hostport:
        if hostport.count(":") != 1:
            return None, None, False
        host, port = hostport.split(":", 1)
        if not _is_valid_hostname_like(host):
            return None, None, False
        return host, port, _is_valid_port(port)
    if not _is_valid_hostname_like(hostport):
        return None, None, False
    return hostport, None, True


def _is_host_shaped_target(segment):
    if not segment or len(segment) > 253:
        return False
    if segment.lower() == "localhost":
        return True
    if segment.startswith("["):
        _host, _port, ok = _split_host_and_port(segment)
        return ok
    if ":" in segment:
        _host, port, ok = _split_host_and_port(segment)
        return ok and port is not None
    if "." in segment:
        if _is_valid_ipv4(segment):
            return True
        if not _is_valid_hostname_like(segment):
            return False
        final_label = segment.rsplit(".", 1)[1]
        return bool(final_label) and final_label[0].isascii() and final_label[0].isalpha()
    return False


def _unquote_bounded(text, max_passes=3):
    cur = text
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _should_redact_fragment(fragment):
    if not fragment:
        return False
    decoded = _unquote_bounded(fragment)
    if "=" in decoded:
        return True
    return ":" in decoded and _SENSITIVE_FRAGMENT_RE.search(decoded) is not None


def _find_scheme_start(text, colon_idx, floor):
    scan_floor = max(floor, colon_idx - 32)
    scheme_start = colon_idx
    while scheme_start > scan_floor and text[scheme_start - 1] in _URL_SCHEME_CHARS:
        scheme_start -= 1
    scheme = text[scheme_start:colon_idx]
    preceded = scheme_start > 0 and text[scheme_start - 1] in _URL_SCHEME_CHARS
    if not scheme or not scheme[0].isascii() or not scheme[0].isalpha() or preceded:
        return -1
    return scheme_start


def _skip_bracketed_ipv6(text, pos, limit):
    if pos < limit and text[pos] == "[":
        close_idx = text.find("]", pos + 1, min(limit, pos + 66))
        if close_idx != -1 and _is_valid_ipv6_inner(text[pos + 1 : close_idx]):
            return close_idx + 1
    return pos


def _scrub_url_authority(path_part):
    if "@" not in path_part:
        return path_part
    first_slash = path_part.find("/")
    if first_slash == -1:
        return "[REDACTED]@" + path_part.rsplit("@", 1)[1]
    before_slash = path_part[:first_slash]
    if not before_slash:
        return path_part
    has_at_before = "@" in before_slash
    effective_at = before_slash.rfind("@") if has_at_before else -1
    after_first_at = before_slash[effective_at + 1 :] if has_at_before else before_slash
    host_before, port_before, valid_hostport = _split_host_and_port(after_first_at)
    is_ipv6_before = after_first_at.startswith("[")
    is_single_label = (
        valid_hostport
        and not is_ipv6_before
        and port_before is None
        and "." not in host_before
        and host_before.lower() != "localhost"
    )
    is_bare_dotted_host = valid_hostport and not is_ipv6_before and port_before is None and "." in host_before

    search_pos = first_slash
    seg_end = -1
    n = len(path_part)
    while search_pos < n:
        at_pos = path_part.find("@", search_pos)
        if at_pos == -1:
            break
        seg_start = at_pos + 1
        if seg_end <= at_pos:
            next_slash = path_part.find("/", seg_start)
            seg_end = n if next_slash == -1 else next_slash
        host_shaped = seg_end - seg_start <= 253 and _is_host_shaped_target(path_part[seg_start:seg_end])
        ends_with_slash = path_part[at_pos - 1] == "/"
        if has_at_before:
            if host_shaped:
                effective_at = at_pos
            elif not ends_with_slash and (not valid_hostport or is_single_label):
                effective_at = at_pos
        else:
            if not valid_hostport:
                if effective_at == -1 or host_shaped:
                    effective_at = at_pos
                    if host_shaped:
                        break
            elif port_before is not None and not is_ipv6_before:
                if host_shaped:
                    effective_at = at_pos
                    break
            elif is_single_label:
                if host_shaped:
                    effective_at = at_pos
                    break
            elif is_bare_dotted_host:
                if host_shaped and not ends_with_slash:
                    effective_at = at_pos
                    break
        search_pos = seg_start
    if effective_at != -1:
        return "[REDACTED]@" + path_part[effective_at + 1 :]
    return path_part


def _scrub_urls(text):
    if "://" not in text:
        return text
    out = []
    pos = 0
    n = len(text)
    next_sep = text.find("://", 0)
    while pos < n and next_sep != -1:
        idx = next_sep
        scheme_start = _find_scheme_start(text, idx, pos)
        if scheme_start == -1:
            out.append(text[pos : idx + 3])
            pos = idx + 3
            next_sep = text.find("://", pos)
            continue
        scheme = text[scheme_start:idx]
        url_start = idx + 3
        scan_from = url_start
        nested_sep = text.find("://", url_start)
        url_end = n
        split_at_nested = False
        while True:
            bound = nested_sep if nested_sep != -1 else n
            i = scan_from
            if i == url_start:
                i = _skip_bracketed_ipv6(text, i, bound)
            while i < bound:
                ch = text[i]
                if ch == "@" and i + 1 < bound and text[i + 1] == "[":
                    j = _skip_bracketed_ipv6(text, i + 1, bound)
                    if j > i + 1:
                        i = j
                        continue
                if ch in _URL_STOP_CHARS:
                    break
                i += 1
            if i < bound or nested_sep == -1:
                url_end = i
                break
            nested_scheme_start = _find_scheme_start(text, nested_sep, url_start)
            if nested_scheme_start != -1:
                q_before = text.find("?", url_start, nested_scheme_start)
                if q_before != -1:
                    j = nested_sep + 3
                    while j < n and text[j] not in _URL_STOP_CHARS:
                        j += 1
                    url_end = j
                    nested_sep = text.find("://", url_end)
                    break
                h_before = text.find("#", url_start, nested_scheme_start)
                if h_before != -1 and _should_redact_fragment(text[h_before + 1 : nested_scheme_start]):
                    j = nested_sep + 3
                    while j < n and text[j] not in _URL_STOP_CHARS:
                        j += 1
                    url_end = j
                    nested_sep = text.find("://", url_end)
                    break
                url_end = nested_scheme_start
                split_at_nested = True
                break
            scan_from = nested_sep + 3
            nested_sep = text.find("://", scan_from)
        rest = text[url_start:url_end]
        q_idx = rest.find("?")
        h_idx = rest.find("#")
        if q_idx != -1 and (h_idx == -1 or q_idx < h_idx):
            path_part = rest[:q_idx]
            suffix = "?[REDACTED]"
        elif h_idx != -1:
            path_part = rest[:h_idx]
            frag = rest[h_idx + 1 :]
            suffix = "#[REDACTED]" if _should_redact_fragment(frag) else "#" + frag
        else:
            path_part = rest
            suffix = ""
        out.append(text[pos:scheme_start])
        out.append(scheme)
        out.append("://")
        out.append(_scrub_url_authority(path_part))
        out.append(suffix)
        pos = url_end
        if nested_sep == -1:
            next_sep = -1
        elif split_at_nested or nested_sep >= url_end:
            next_sep = nested_sep
        else:
            next_sep = text.find("://", url_end)
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _replace_auth_header(match):
    return match.group(1) + (match.group(2) or "") + "[REDACTED]"


def _sanitize_log_text(value, max_chars=_MAX_SANITIZE_CHARS):
    """Linear-time O(N) sanitizer for logs, status lines, and raised details."""
    if value is None:
        return ""
    cap = (
        _MAX_SANITIZE_CHARS if not _is_strict_int(max_chars) or max_chars <= 0 else min(max_chars, _MAX_SANITIZE_CHARS)
    )
    text = value if type(value) is str else str(value)
    if len(text) > cap:
        text = text[:cap]
    text = _strip_ansi_linear(text)
    text = _scrub_pem_blocks(text)
    text = _neutralize_controls(text)
    text = _scrub_urls(text)
    text = _REDACT_HEADER_RE.sub(_replace_auth_header, text)
    text = _REDACT_BEARER_RE.sub(r"\1[REDACTED]", text)
    text = _REDACT_TOKEN_PREFIX_RE.sub("[REDACTED]", text)
    text = _REDACT_KV_RE.sub(r"\1\2[REDACTED]", text)
    return text


def _open_macos_root_symlink(cur_fd, part):
    lst = os.lstat(part, dir_fd=cur_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, "refusing non-root or non-symlink root entry")
    target = os.readlink(part, dir_fd=cur_fd)
    expected = "private/" + part
    if target not in (expected, "/" + expected):
        raise OSError(errno.ELOOP, "refusing unexpected macOS root symlink target")
    private_fd = os.open("private", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _OPEN_CLOEXEC, dir_fd=cur_fd)
    target_fd = None
    try:
        priv_st = os.fstat(private_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
            raise OSError(errno.ELOOP, "macOS /private directory failed ownership verification")
        target_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _OPEN_CLOEXEC, dir_fd=private_fd)
        tgt_st = os.fstat(target_fd)
        if not stat.S_ISDIR(tgt_st.st_mode) or tgt_st.st_uid != 0:
            raise OSError(errno.ELOOP, "macOS /private target directory failed ownership verification")
        return target_fd
    except BaseException:
        if target_fd is not None:
            try:
                os.close(target_fd)
            except OSError:
                pass
        raise
    finally:
        try:
            os.close(private_fd)
        except OSError:
            pass


def _open_dir_nofollow(dir_path, create=False, mode=_PRIVATE_DIR_MODE):
    _validate_path_string(dir_path, label="directory")
    parts = [p for p in dir_path.split("/") if p and p != "."]
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | _OPEN_CLOEXEC)
    try:
        for idx, part in enumerate(parts):
            created = False
            try:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _OPEN_CLOEXEC, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    exc.errno in (errno.ELOOP, errno.ENOTDIR)
                    and sys.platform == "darwin"
                    and idx == 0
                    and part in _MACOS_ROOT_SYMLINKS
                ):
                    next_fd = _open_macos_root_symlink(cur_fd, part)
                elif exc.errno == errno.ENOENT and create:
                    try:
                        os.mkdir(part, mode, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _OPEN_CLOEXEC, dir_fd=cur_fd)
                else:
                    raise
            try:
                st = os.fstat(next_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError(errno.ENOTDIR, "path component is not a directory")
                if created:
                    os.fchmod(next_fd, mode)
                    try:
                        os.fsync(cur_fd)
                    except OSError as fsync_exc:
                        if fsync_exc.errno not in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
                            raise
            except BaseException:
                try:
                    os.close(next_fd)
                except OSError:
                    pass
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _split_validated_path(path):
    _validate_path_string(path, label="file path")
    parent, name = os.path.split(path)
    if not name or name in (".", "..") or "/" in name:
        raise ValueError("invalid file name")
    return parent, name


def _open_file_nofollow(
    path, flags, mode=_PRIVATE_FILE_MODE, create_dirs=False, dir_mode=_PRIVATE_DIR_MODE, single_link=False
):
    parent, name = _split_validated_path(path)
    dir_fd = _open_dir_nofollow(parent, create=create_dirs, mode=dir_mode)
    try:
        fd = os.open(name, flags | os.O_NOFOLLOW | _OPEN_CLOEXEC | _OPEN_NONBLOCK, mode, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "path is not a regular file")
        if single_link and st.st_nlink != 1:
            raise OSError(errno.EMLINK, "refusing hardlinked file")
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _safe_file_exists_nofollow(path):
    try:
        parent, name = _split_validated_path(path)
        dir_fd = _open_dir_nofollow(parent, create=False)
        try:
            st = os.lstat(name, dir_fd=dir_fd)
            return stat.S_ISREG(st.st_mode)
        finally:
            os.close(dir_fd)
    except (OSError, ValueError):
        return False


def _safe_unlink_nofollow(path):
    parent, name = _split_validated_path(path)
    dir_fd = _open_dir_nofollow(parent, create=False)
    try:
        st = os.lstat(name, dir_fd=dir_fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "refusing to unlink non-regular file")
        os.unlink(name, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def _safe_read_bytes(path, max_bytes, from_tail=False):
    fd = _open_file_nofollow(path, os.O_RDONLY, create_dirs=False)
    try:
        st = os.fstat(fd)
        if not from_tail and st.st_size > max_bytes:
            raise ValueError("file exceeds maximum allowed size")
        seeked = False
        if from_tail and st.st_size > max_bytes:
            os.lseek(fd, -max_bytes, os.SEEK_END)
            seeked = True
        chunks = []
        total = 0
        limit = max_bytes if from_tail else max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65_536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
        if not from_tail and len(data) > max_bytes:
            raise ValueError("file exceeds maximum allowed size")
        if seeked:
            nl = data.find(b"\n")
            data = data[nl + 1 :] if nl != -1 else b""
        return data
    finally:
        os.close(fd)


def _safe_read_text(path, max_bytes, from_tail=False, errors="strict"):
    return _safe_read_bytes(path, max_bytes, from_tail=from_tail).decode("utf-8", errors=errors)


def _write_all_fd(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def _safe_atomic_write_text(path, content, mode=_PRIVATE_FILE_MODE, dir_mode=_PRIVATE_DIR_MODE):
    data = content.encode("utf-8")
    parent, name = _split_validated_path(path)
    dir_fd = _open_dir_nofollow(parent, create=True, mode=dir_mode)
    tmp_name = None
    fd = None
    replaced = False
    try:
        for _ in range(8):
            candidate = ".%s.%d.%s.tmp" % (name[:48], os.getpid(), secrets.token_hex(8))
            try:
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _OPEN_CLOEXEC,
                    _PRIVATE_FILE_MODE,
                    dir_fd=dir_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd is None or tmp_name is None:
            raise OSError(errno.EEXIST, "could not create temporary file")
        _write_all_fd(fd, data)
        os.fchmod(fd, mode)
        try:
            os.fsync(fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
                raise
        os.close(fd)
        fd = None
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
                raise
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _safe_append_text(path, content, mode=_PRIVATE_FILE_MODE, dir_mode=_PRIVATE_DIR_MODE):
    data = content.encode("utf-8")
    fd = _open_file_nofollow(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        mode=mode,
        create_dirs=True,
        dir_mode=dir_mode,
        single_link=True,
    )
    try:
        _write_all_fd(fd, data)
    finally:
        os.close(fd)


def _reject_json_constant(_value):
    raise ValueError("non-standard JSON constant rejected")


def _parse_json_int(token):
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _JSON_MAX_STR_DIGITS:
        raise ValueError("JSON integer exceeds 4300-digit limit")
    try:
        return int(token)
    except (ValueError, OverflowError) as exc:
        raise ValueError("invalid JSON integer") from exc


def _precheck_json_text(text, max_nodes=_MAX_JSON_NODES, max_depth=_MAX_JSON_DEPTH):
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    expect_value = True
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("raw surrogate code point in JSON")
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == '"':
            if expect_value:
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON node limit exceeded")
                expect_value = False
            i += 1
            while i < n:
                sc = text[i]
                scode = ord(sc)
                if 0xD800 <= scode <= 0xDFFF:
                    raise ValueError("raw surrogate in JSON string")
                if sc == "\\":
                    if i + 1 >= n:
                        raise ValueError("unterminated escape in JSON string")
                    esc = text[i + 1]
                    if esc == "u":
                        if i + 6 > n:
                            raise ValueError("truncated unicode escape in JSON string")
                        hex_part = text[i + 2 : i + 6]
                        try:
                            cp = int(hex_part, 16)
                        except ValueError as exc:
                            raise ValueError("invalid unicode escape in JSON string") from exc
                        if 0xDC00 <= cp <= 0xDFFF:
                            raise ValueError("unpaired low surrogate in JSON string")
                        if 0xD800 <= cp <= 0xDBFF:
                            if i + 12 > n or text[i + 6 : i + 8] != "\\u":
                                raise ValueError("unpaired high surrogate in JSON string")
                            try:
                                low = int(text[i + 8 : i + 12], 16)
                            except ValueError as exc:
                                raise ValueError("invalid low surrogate escape in JSON string") from exc
                            if not (0xDC00 <= low <= 0xDFFF):
                                raise ValueError("unpaired high surrogate in JSON string")
                            i += 12
                            continue
                        i += 6
                        continue
                    i += 2
                    continue
                if sc == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch in "{[":
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth limit exceeded")
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            expect_value = True
            i += 1
            continue
        if ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON closer")
            expect_value = False
            i += 1
            continue
        if ch in ",:":
            expect_value = True
            i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            expect_value = False
            if ch == "-":
                i += 1
            int_digits = 0
            while i < n and "0" <= text[i] <= "9":
                int_digits += 1
                if int_digits > _JSON_MAX_STR_DIGITS:
                    raise ValueError("JSON integer exceeds 4300-digit limit")
                i += 1
            if i < n and text[i] == ".":
                i += 1
                while i < n and "0" <= text[i] <= "9":
                    i += 1
            if i < n and text[i] in "eE":
                i += 1
                if i < n and text[i] in "+-":
                    i += 1
                while i < n and "0" <= text[i] <= "9":
                    i += 1
            continue
        if ch.isalpha():
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            expect_value = False
            while i < n and text[i].isalpha():
                i += 1
            continue
        i += 1


def _reject_duplicate_json_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key rejected")
        obj[key] = value
    return obj


def _validate_json_tree(obj, max_nodes=_MAX_JSON_NODES, max_depth=_MAX_JSON_DEPTH):
    stack = [(obj, 0)]
    seen = 0
    while stack:
        node, depth = stack.pop()
        seen += 1
        if seen > max_nodes:
            raise ValueError("JSON node limit exceeded")
        if depth > max_depth:
            raise ValueError("JSON nesting depth limit exceeded")
        if type(node) is dict:
            for k, v in node.items():
                if type(k) is not str:
                    raise ValueError("JSON object key must be str")
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in k):
                    raise ValueError("surrogate in JSON key")
                stack.append((v, depth + 1))
        elif type(node) is list:
            for item in node:
                stack.append((item, depth + 1))
        elif type(node) is float:
            if not math.isfinite(node):
                raise ValueError("non-finite float in JSON")
        elif type(node) is str:
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in node):
                raise ValueError("surrogate in JSON string")
        elif node is not None and type(node) is not bool and type(node) is not int:
            raise ValueError("unexpected JSON value type")


def _safe_load_json(raw_bytes, max_bytes=_MAX_JSON_BYTES, max_nodes=_MAX_JSON_NODES, max_depth=_MAX_JSON_DEPTH):
    if type(raw_bytes) is not bytes and type(raw_bytes) is not bytearray:
        raise ValueError("JSON payload must be bytes")
    if len(raw_bytes) > max_bytes:
        raise ValueError("JSON payload exceeds byte cap")
    text = raw_bytes.decode("utf-8")
    _precheck_json_text(text, max_nodes=max_nodes, max_depth=max_depth)
    data = json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_int=_parse_json_int,
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    _validate_json_tree(data, max_nodes=max_nodes, max_depth=max_depth)
    return data


def _safe_read_json_dict(path, max_bytes=_MAX_JSON_BYTES):
    raw = _safe_read_bytes(path, max_bytes=max_bytes)
    data = _safe_load_json(raw, max_bytes=max_bytes)
    return data if type(data) is dict else {}


def _parse_strict_uint(value):
    if type(value) is not str or not value or len(value) > _JSON_MAX_STR_DIGITS:
        return None
    if not (value.isascii() and value.isdigit()):
        return None
    try:
        return int(value)
    except (ValueError, OverflowError):
        return None


def _parse_finite_float(value):
    if type(value) is not str:
        return None
    stripped = value.strip()
    if not stripped or len(stripped) > 64 or not stripped.isascii():
        return None
    try:
        parsed = float(stripped)
    except (ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) else None


def _validate_run_args(args):
    if (type(args) is not list and type(args) is not tuple) or not args:
        raise ValueError("command args must be a non-empty list or tuple")
    validated = []
    for idx, arg in enumerate(args):
        if type(arg) is not str:
            raise ValueError("command arg must be a string")
        if "\x00" in arg or any(0xD800 <= ord(ch) <= 0xDFFF for ch in arg):
            raise ValueError("command arg contains NUL or surrogate")
        if idx == 0 and (not arg or arg.startswith("-") or _has_forbidden_chars(arg)):
            raise ValueError("invalid command executable")
        validated.append(arg)
    return validated


def _validate_timeout(timeout):
    if type(timeout) is not int and type(timeout) is not float:
        raise ValueError("timeout must be a positive finite number")
    try:
        numeric = float(timeout)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError("timeout must be a positive finite number") from exc
    if not math.isfinite(numeric) or numeric <= 0:
        raise ValueError("timeout must be a positive finite number")
    return timeout


def _strip_legacy_control_et_block(text):
    """Remove the legacy unmarked Mac block in linear O(N) time."""
    lines = text.splitlines(keepends=True)
    n = len(lines)
    if n == 0:
        return text
    has_footer = [False] * (n + 1)
    for i in range(n - 1, -1, -1):
        has_footer[i] = bool(_LEGACY_ET_FOOTER_RE.match(lines[i])) or has_footer[i + 1]
    out = []
    i = 0
    while i < n:
        if lines[i].startswith(_LEGACY_ET_HEADER) and has_footer[i + 1]:
            j = i + 1
            while j < n and not _LEGACY_ET_FOOTER_RE.match(lines[j]):
                j += 1
            i = j + 1 if j < n else n
            continue
        out.append(lines[i])
        i += 1
    return "".join(out)


def _strip_matching_quotes(value):
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ('"', "'"):
        return stripped[1:-1]
    return stripped


PREFIX = _resolve_optional_path_env("PREFIX", "/data/data/com.termux/files/usr")
HOME = _resolve_home(os.environ)
# Termux app-private $PREFIX/tmp, not shared system temp storage.
TMPDIR = _resolve_optional_path_env("TMPDIR", PREFIX + "/tmp")
os.environ["PATH"] = PREFIX + "/bin:" + PREFIX + "/sbin:" + os.environ.get("PATH", "")
os.environ["LC_ALL"] = "C"

# All stayturgid files live under one root per filesystem (self-healing: every
# writer mkdir -p's its dir, so a user-deleted dir just gets recreated).
STG = os.path.join(HOME, ".stayturgid")  # Termux-private root
_ENV_FILE = os.path.join(STG, "env")
if _safe_file_exists_nofollow(_ENV_FILE):
    try:
        for _line in _safe_read_text(_ENV_FILE, max_bytes=_MAX_CONFIG_BYTES).splitlines():
            _line = _line.strip()
            if _line.startswith("export STAYTURGID_SD="):
                _candidate_sd = _strip_matching_quotes(_line.split("=", 1)[1])
                try:
                    os.environ["STAYTURGID_SD"] = _validate_path_string(
                        _candidate_sd, label="STAYTURGID_SD", reject_tilde=True
                    )
                except ValueError:
                    pass
    except (OSError, ValueError):
        pass
SD = _resolve_optional_path_env("STAYTURGID_SD", "/sdcard/stayturgid")  # shared-storage root


def ensure_parent(path, mode=_PRIVATE_DIR_MODE):
    """Create parent dir safely without following symlinks so stayturgid dirs self-heal."""
    try:
        parent = os.path.dirname(path)
        if parent:
            dir_fd = _open_dir_nofollow(parent, create=True, mode=mode)
            os.close(dir_fd)
    except (OSError, ValueError):
        pass
    return path


LOCKFILE = os.path.join(TMPDIR, "stayturgid-repair.lock")
LOG = os.path.join(STG, "logs", "repair.log")
LOG_JSONL = os.path.join(STG, "logs", "repair.jsonl")
SDLOG = os.path.join(SD, "logs", "watchdog.log")
SDLOG_JSONL = os.path.join(SD, "logs", "watchdog.jsonl")
# Dual-write STATUS to the shared log. Fire OS cannot use a Termux-private
# path, and STAYTURGID_SD may be ~/.stayturgid/shared.
SDCARD_WATCHDOG_LOG = "/sdcard/stayturgid/logs/watchdog.log"
SDCARD_WATCHDOG_JSONL = "/sdcard/stayturgid/logs/watchdog.jsonl"
STATE_JSON = os.path.join(STG, "run", "state.json")
TAILSCALE_PACKAGE = "com.tailscale.ipn"
TAILSCALE_CONTROL_HOST = "controlplane.tailscale.com"
TAILSCALE_RECEIVER = "com.tailscale.ipn/com.tailscale.ipn.IPNReceiver"
# Same action the native agent broadcasts (CatastrophicRepair.TAILSCALE_CONNECT_ACTION).
TAILSCALE_CONNECT_ACTION = "com.tailscale.ipn.CONNECT_VPN"


def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_iso():
    """ISO 8601 timestamp with milliseconds for JSONL/OTel schema."""
    now = datetime.datetime.now()
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (now.microsecond // 1000)


def _detect_hostname():
    """Return device id from device.json, falling back to 'unknown'."""
    for path in (
        os.path.join(SD, "state", "device.json"),
        os.path.join(STG, "state", "device.json"),
    ):
        try:
            d = _safe_read_json_dict(path)
            raw_id = d.get("id")
            if _is_nonempty_clean_str(raw_id, max_chars=_MAX_HOSTNAME_CHARS):
                return _sanitize_log_text(raw_id, max_chars=_MAX_HOSTNAME_CHARS)
        except (OSError, ValueError):
            continue
    return "unknown"


def log_json(msg, level=INFO):
    """Write a single JSON line (OTel schema) to repair.jsonl and watchdog.jsonl."""
    safe_level = level if _is_strict_int(level) else INFO
    level_label = _SEV_LABEL.get(safe_level, "INFO").lower()
    entry = json.dumps(
        {
            "timestamp": ts_iso(),
            "level": level_label,
            "hostname": _detect_hostname(),
            "tag": "repair",
            "pid": os.getpid(),
            "tid": 0,
            "message": _sanitize_log_text(msg),
        }
    )
    jsonl_paths = [LOG_JSONL, SDLOG_JSONL]
    if os.path.normpath(SDLOG_JSONL) != os.path.normpath(SDCARD_WATCHDOG_JSONL):
        jsonl_paths.append(SDCARD_WATCHDOG_JSONL)
    for path in jsonl_paths:
        try:
            _safe_append_text(path, entry + "\n", mode=_PRIVATE_FILE_MODE)
        except (OSError, ValueError):
            pass


def log(msg, level=INFO):
    safe_level = level if _is_strict_int(level) else INFO
    clean_msg = _sanitize_log_text(msg)
    line = "%s [repair] %s: %s" % (ts(), _SEV_LABEL.get(safe_level, "INFO"), clean_msg)
    paths = [LOG, SDLOG]
    if os.path.normpath(SDLOG) != os.path.normpath(SDCARD_WATCHDOG_LOG):
        paths.append(SDCARD_WATCHDOG_LOG)
    for path in paths:
        try:
            _safe_append_text(path, line + "\n", mode=_PRIVATE_FILE_MODE)
        except (OSError, ValueError):
            pass
    # Dual-write structured JSONL alongside the legacy text log.
    try:
        log_json(clean_msg, safe_level)
    except Exception:
        pass  # best effort — JSONL write failure must not break self-heal


def _write_status(status):
    """Write STATUS line to run/repair.status for Ansible/module consumers.
    Also updates run/state.json atomically with parsed status fields.
    """
    clean_status = _sanitize_log_text(status)
    status_path = os.path.join(STG, "run", "repair.status")
    try:
        _safe_atomic_write_text(status_path, clean_status + "\n", mode=_PRIVATE_FILE_MODE)
    except (OSError, ValueError):
        pass
    # Parse status string and write atomically to state.json.
    try:
        fields = {}
        for token in clean_status.split():
            if "=" in token:
                k, v = token.split("=", 1)
                if _is_nonempty_clean_str(k, max_chars=64):
                    fields[k] = v
        # Read existing state, merge repair namespace.
        current = {}
        try:
            current = _safe_read_json_dict(STATE_JSON)
        except (OSError, ValueError):
            current = {}
        fields["timestamp"] = ts_iso()
        current["repair"] = fields
        _safe_atomic_write_text(STATE_JSON, json.dumps(current) + "\n", mode=_PRIVATE_FILE_MODE)
    except Exception:
        pass  # best effort — state.json write failure must not block self-heal


def trim_log(path, keep=500, over=1000):
    if not _is_strict_int(keep) or keep < 0 or not _is_strict_int(over) or over < 0:
        return
    try:
        lines = _safe_read_text(path, max_bytes=_MAX_LOG_READ_BYTES, from_tail=True, errors="replace").splitlines(
            keepends=True
        )
    except (OSError, ValueError):
        return
    if len(lines) <= over:
        return
    lock_path = path + ".lock"
    raw_fd = None
    try:
        raw_fd = _open_file_nofollow(
            lock_path,
            os.O_RDWR | os.O_CREAT,
            mode=_LOCKFILE_MODE,
            create_dirs=True,
            dir_mode=_PRIVATE_DIR_MODE,
            single_link=True,
        )
        fcntl.flock(raw_fd, fcntl.LOCK_EX)
        try:
            os.fchmod(raw_fd, _LOCKFILE_MODE)
            latest = _safe_read_text(path, max_bytes=_MAX_LOG_READ_BYTES, from_tail=True, errors="replace").splitlines(
                keepends=True
            )
            if len(latest) > over:
                kept = latest[-keep:] if keep > 0 else []
                _safe_atomic_write_text(path, "".join(kept), mode=_PRIVATE_FILE_MODE)
        finally:
            try:
                fcntl.flock(raw_fd, fcntl.LOCK_UN)
            except OSError:
                pass
    except (OSError, ValueError):
        pass
    finally:
        if raw_fd is not None:
            try:
                os.close(raw_fd)
            except OSError:
                pass


def run(args, timeout=15):
    """Run a command via the sandbox/real PATH; return (rc, stdout)."""
    try:
        cmd = _validate_run_args(args)
        safe_timeout = _validate_timeout(timeout)
    except ValueError:
        return 126, ""
    try:
        p = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=safe_timeout,
            close_fds=True,
        )
        rc = p.returncode if type(p.returncode) is int else 126
        return rc, p.stdout or ""
    except OSError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return 124, ""


def sh_adb(cmd, timeout=15):
    """adb -s localhost:5555 shell <cmd> — cmd is one string, matching $SH "...".
    Returns (rc, stdout without CR)."""
    if type(cmd) is not str or "\x00" in cmd or any(0xD800 <= ord(ch) <= 0xDFFF for ch in cmd):
        return 126, ""
    rc, out = run(["adb", "-s", "localhost:5555", "shell", cmd], timeout=timeout)
    return rc, out.replace("\r", "")


def sshd_listening():
    rc, out = run(["ss", "-tln"])
    if _is_rc_ok(rc) and ":8022 " in out:
        return True
    rc, out = run(["netstat", "-tln"])
    return _is_rc_ok(rc) and ":8022 " in out


def _sshd_liveness_pattern():
    try:
        fn = getattr(_shell_lib(), "sshd_liveness_pattern", None)
        if fn is not None:
            return fn(PREFIX)
    except ImportError:
        pass
    return "^(%s/bin/)?sshd( |$)" % re.sub(r"([\\.^$*+?()[\]{}|])", r"\\\1", PREFIX)


def sshd_up():
    sv = os.path.join(PREFIX, "bin", "sv")
    svc = os.path.join(PREFIX, "var", "service", "sshd")
    if _safe_file_exists_nofollow(sv) and os.access(sv, os.X_OK) and not svc.startswith("-"):
        rc, out = run([sv, "status", svc])
        if _is_rc_ok(rc) and any(line.startswith("run:") for line in (out or "").splitlines()):
            return True
    pattern = _sshd_liveness_pattern()
    if type(pattern) is str and pattern and not pattern.startswith("-"):
        if _is_rc_ok(run(["pgrep", "-f", pattern])[0]):
            return True
    return sshd_listening()


def sv_up_sshd():
    """Bring sshd up under runit (sv up sshd); False → caller starts it bare.

    Matches start_adb.try_sv_up_sshd: one supervised instance owned by
    runsv, shared with every other recovery trigger, instead of a bare
    listener racing it for port 8022.
    """
    sv = os.path.join(PREFIX, "bin", "sv")
    svdir = os.path.join(PREFIX, "var", "service")
    if not (_safe_file_exists_nofollow(sv) and os.access(sv, os.X_OK) and os.path.isdir(os.path.join(svdir, "sshd"))):
        return False
    try:
        safe_svdir = _validate_path_string(svdir, label="svdir", reject_tilde=True)
        logdir = _validate_path_string(os.path.join(PREFIX, "var", "log"), label="logdir", reject_tilde=True)
    except ValueError:
        return False
    # -f with the service dir, not -x: a runsvdir started by absolute path
    # shows a truncated path as its process name, so -x misses it and a second
    # supervisor gets started.
    if not _is_rc_ok(run(["pgrep", "-f", "[r]unsvdir " + safe_svdir])[0]):
        # LOGDIR: the services' svlogd needs it (see boot/00-start-services.sh).
        run(
            [
                "sh",
                "-c",
                "LOGDIR=%s setsid runsvdir %s >/dev/null 2>&1 &" % (shlex.quote(logdir), shlex.quote(safe_svdir)),
            ]
        )
        time.sleep(2)
    env_svdir = os.environ.get("SVDIR")
    os.environ["SVDIR"] = safe_svdir
    try:
        rc, _out = run([sv, "up", "sshd"])
    finally:
        if env_svdir is None:
            os.environ.pop("SVDIR", None)
        else:
            os.environ["SVDIR"] = env_svdir
    return _is_rc_ok(rc)


_adb_auth_state = {"last": None}


def _shell_lib():
    """stayturgid_shell, deployed beside this script; owns the adb auth gate."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import stayturgid_shell

    return stayturgid_shell


# The import pins the no-emulator-scan setting before this script's first adb
# call, which can be the one that starts Termux's adb server.
try:
    _shell_lib()
except ImportError:
    pass


def adb_connect():
    """Gated ``adb connect localhost:5555`` → "device", "waiting" or "down".

    Shared with every other caller of Termux's adb server so that, while
    Termux's key is unauthorised, one dialog is outstanding rather than one
    per caller (see stayturgid_shell.adb_connect).
    """
    state = _shell_lib().adb_connect()
    _adb_auth_state["last"] = state
    return state


def adb_auth_waiting():
    """True when this run's last gated connect stood down for the user."""
    return _adb_auth_state["last"] == "waiting"


def privileged_shell():
    """Return True if localhost:5555 gives a uid-2000 shell."""
    if adb_connect() != "device":
        return False
    _rc, out = sh_adb("id -u")
    return out.strip() == "2000"


# Script path doubles as the pgrep -f marker (its argv contains the path,
# not any text inside the script body) — distinct from shizuku_server itself.
_WATCHDOG_SCRIPT_PATH = "/data/local/tmp/stayturgid_shizuku_watchdog.sh"
_WATCHDOG_LOG = "/data/local/tmp/stayturgid_shizuku_watchdog.log"
# ShizukuTendCF keeps a durable marker once its own "Allow USB debugging?"
# dialog goes unanswered. While it is set a plain HEADLESS_START is withheld
# (result 4, data AUTH_UNANSWERED) and HEADLESS_STATUS ends with
# " AUTH_UNANSWERED". Only `--ez force true` clears it, and that is for an
# operator at the phone: nothing here may send it. Older builds never report
# either, which reads as "answered".
SHIZUKU_AUTH_UNANSWERED = "AUTH_UNANSWERED"
SHIZUKU_START_WITHHELD_MSG = (
    "shizuku start withheld: ADB authorisation dialog unanswered; operator: tap Attempt now on the phone"
)
SHIZUKU_NATIVE_START_MSG = "shizuku started natively (ADB authorisation dialog unanswered)"
# While HEADLESS_START is withheld the loop, already uid shell, runs the
# installed APK's own starter: no manager app involved, so no key is offered.
_WATCHDOG_SCRIPT_BODY = (
    "#!/system/bin/sh\n"
    "withheld=0\n"
    "while true; do\n"
    "  status=$(am broadcast -a moe.shizuku.privileged.api.HEADLESS_STATUS "
    "-n moe.shizuku.privileged.api/af.shizuku.manager.receiver.HeadlessStartStopReceiver 2>/dev/null)\n"
    '  case "$status" in\n'
    "    *AUTH_UNANSWERED*) unanswered=1 ;;\n"
    "    *) unanswered=0 ;;\n"
    "  esac\n"
    '  if [ "$unanswered" = 0 ] && ! pgrep -f "[s]hizuku_(plus_)?server" >/dev/null; then\n'
    '    case "$status" in\n'
    '      *"result=0"*) ;;\n'
    "      *) reply=$(am broadcast -a moe.shizuku.privileged.api.HEADLESS_START "
    "-n moe.shizuku.privileged.api/af.shizuku.manager.receiver.HeadlessStartStopReceiver 2>&1)\n"
    '         case "$reply" in *AUTH_UNANSWERED*|*"result=4"*) unanswered=1 ;; esac ;;\n'
    "    esac\n"
    "  fi\n"
    '  if [ "$unanswered" = 1 ] && [ "${status#*result=0}" = "$status" ] '
    '&& ! pgrep -f "[s]hizuku_(plus_)?server" >/dev/null; then\n'
    '    d=$(pm path moe.shizuku.privileged.api 2>/dev/null | sed -n "s/^package://p" | head -n 1)\n'
    "    d=${d%/*}\n"
    "    abi=$(getprop ro.product.cpu.abi 2>/dev/null)\n"
    '    case "$abi" in\n'
    "      arm64-v8a) abi=arm64 ;;\n"
    "      armeabi-v7a) abi=arm ;;\n"
    "      x86_64) abi=x86_64 ;;\n"
    "      x86) abi=x86 ;;\n"
    "      *) abi= ;;\n"
    "    esac\n"
    "    libdir=\n"
    '    if [ -n "$abi" ] && [ -x "$d/lib/$abi/libshizuku.so" ]; then\n'
    "      libdir=$d/lib/$abi\n"
    "    else\n"
    '      for e in "$d"/lib/*/libshizuku.so; do\n'
    '        if [ -x "$e" ]; then libdir=${e%/*}; break; fi\n'
    "      done\n"
    "    fi\n"
    '    if [ -n "$libdir" ]; then\n'
    '      LD_LIBRARY_PATH=$libdir "$libdir/libshizuku.so" >/dev/null 2>&1\n'
    "      sleep 2\n"
    '      if pgrep -f "[s]hizuku_(plus_)?server" >/dev/null; then\n'
    '        echo "$(date "+%Y-%m-%d %H:%M:%S") [shizuku-watchdog] NOTICE: ' + SHIZUKU_NATIVE_START_MSG + '"\n'
    "      fi\n"
    "    fi\n"
    "  fi\n"
    '  if [ "$unanswered" != "$withheld" ]; then\n'
    '    if [ "$unanswered" = 1 ]; then\n'
    '      echo "$(date "+%Y-%m-%d %H:%M:%S") [shizuku-watchdog] WARNING: ' + SHIZUKU_START_WITHHELD_MSG + '"\n'
    "    else\n"
    '      echo "$(date "+%Y-%m-%d %H:%M:%S") [shizuku-watchdog] NOTICE: ADB authorisation answered; HEADLESS_START resumes"\n'
    "    fi\n"
    "    withheld=$unanswered\n"
    "  fi\n"
    "  sleep 60\n"
    "done\n"
)


def ensure_shizuku_watchdog():
    """Spawn a detached UID-2000 shell loop (setsid, ppid=1) that restarts
    shizuku_server if it dies, independent of Shizuku's own app-level
    WatchdogService (which is just a regular Android process and subject to
    the same OS battery/OOM killing as anything else). Idempotent — only
    spawns if not already running. Requires privileged_shell() to already be
    true (uses sh_adb, i.e. Shizuku's own local adbd loopback) — this cannot
    help bootstrap Shizuku from nothing, only keep it running once it's up
    once. See docs/operations/sessions/session-2026-07-25-k1-verification.md
    for why the previous am-broadcast-based restart from Termux never worked
    (INTERACT_ACROSS_USERS_FULL, which Termux can never hold) and why this
    replaces it instead of trying to fix that broadcast path.

    The loop body is pushed as a script FILE via base64 (not an inline
    `setsid sh -c '...'` string) deliberately — an earlier version used
    nested quoting through bash -> adb shell -> sh -c -> pgrep -f "...", and
    the multi-layer escaping silently mangled the `while true` loop into
    something that ran one pass and exited, which looked exactly like the OS
    killing it. base64 has no shell-special characters, so there is nothing
    left to mis-escape.
    """
    # Bracket-escape one character so this check's own `pgrep -f` invocation
    # doesn't match its own argv (classic pgrep -f self-match footgun —
    # confirmed live: the naive bare-path version always reported "already
    # running" even with nothing actually running, since the pgrep command's
    # own command line literally contains the search string). Same trick
    # already used correctly elsewhere in this file for shizuku_server.
    watchdog_pgrep_pattern = _WATCHDOG_SCRIPT_PATH.replace("/s", "/[s]", 1)
    rc, pids = sh_adb("pgrep -f " + watchdog_pgrep_pattern)
    replaced = False
    if _is_rc_ok(rc):
        # A loop left over from an older deploy keeps running its old body
        # forever. When the server's process name changed (ShizukuTendCF's
        # shizuku_plus_server) the old loop could no longer see the server
        # and launched the starter every 60 s, each attempt crashing a second
        # server (p7a logged 177). Only a loop running the current body may stay.
        _rc, current = sh_adb("cat " + _WATCHDOG_SCRIPT_PATH)
        if current.strip() == _WATCHDOG_SCRIPT_BODY.strip():
            return "already running"
        # SIGKILL: the s24 loop ignored a plain kill while parked in sleep.
        valid_pids = [tok for tok in pids.split() if _PID_RE.match(tok) and int(tok) > 1][:64]
        if valid_pids:
            sh_adb("kill -9 " + " ".join(valid_pids))
        replaced = True
    encoded = base64.b64encode(_WATCHDOG_SCRIPT_BODY.encode("utf-8")).decode("ascii")
    rc, out = sh_adb(
        "echo {b64} | base64 -d > {path} && chmod 755 {path}".format(b64=encoded, path=_WATCHDOG_SCRIPT_PATH)
    )
    if not _is_rc_ok(rc):
        return "spawn FAILED (write): " + _sanitize_log_text(out.strip())
    rc, out = sh_adb(
        "nohup setsid sh {path} </dev/null >>{log} 2>&1 &".format(path=_WATCHDOG_SCRIPT_PATH, log=_WATCHDOG_LOG)
    )
    if not _is_rc_ok(rc):
        return "spawn FAILED (exec): " + _sanitize_log_text(out.strip())
    time.sleep(2)
    rc, out = sh_adb("pgrep -f " + watchdog_pgrep_pattern)
    if not _is_rc_ok(rc):
        return "spawn FAILED (did not stay up): " + _sanitize_log_text(out.strip())
    return "replaced stale loop" if replaced else "spawned"


SHIZUKU_PKG = "moe.shizuku.privileged.api"
_SHIZUKU_RECEIVER = SHIZUKU_PKG + "/af.shizuku.manager.receiver.HeadlessStartStopReceiver"
# Byte-identical to staleness_probe() in
# ansible_collections/stayturgid/android_common/plugins/module_utils/shizuku_staleness.py,
# which documents how it measures; this file runs on the phone, where the
# collection is not installed. tests/python/test_stayturgid_repair.py keeps the
# two equal.
SHIZUKU_STALENESS_PROBE = (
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
    't=$(dumpsys package moe.shizuku.privileged.api 2>/dev/null | sed -n "s/^ *lastUpdateTime=//p" | head -n 1); '
    'if [ -n "$t" ]; then upd=$(date -d "$t" +%s 2>/dev/null || date -D "%Y-%m-%d %H:%M:%S" -d "$t" +%s 2>/dev/null); fi; '
    "v=unknown; "
    'if isnum "$start" && isnum "$upd" && isnum "$now" '
    '&& [ "$upd" -le $((now + 30)) ] && [ "$start" -le $((now + 30)) ]; then '
    'if [ $((start + 30)) -lt "$upd" ]; then v=yes; else v=no; fi; '
    "fi; "
    'echo "shizuku_server_start=${start:-unknown}"; '
    'echo "shizuku_pkg_update=${upd:-unknown}"; '
    'echo "shizuku_server_stale=$v"'
)
# A restart that does not take (or a misread clock) must not cycle the server
# every 5-minute repair pass.
SHIZUKU_STALE_RESTART_COOLDOWN_SEC = 1800
SHIZUKU_STALE_RESTART_STAMP = os.path.join(STG, "state", "shizuku-stale-restart")
SHIZUKU_STOP_TIMEOUT = 10
SHIZUKU_START_TIMEOUT = 20


def shizuku_staleness():
    """Run the staleness probe: (yes|no|unknown, server_start, package_updated)."""
    rc, out = sh_adb(SHIZUKU_STALENESS_PROBE, timeout=20)
    fields = {}
    for line in out.splitlines() if _is_rc_ok(rc) else []:
        key, sep, value = line.strip().partition("=")
        if sep:
            fields[key] = value.strip()
    stale = fields.get("shizuku_server_stale")
    epochs = [fields.get(k, "") for k in ("shizuku_server_start", "shizuku_pkg_update")]
    started, updated = [_parse_strict_uint(v) for v in epochs]
    return (stale if stale in ("yes", "no") else "unknown"), started, updated


def _shizuku_running():
    _rc, out = sh_adb("am broadcast -a %s.HEADLESS_STATUS -p %s 2>/dev/null" % (SHIZUKU_PKG, SHIZUKU_PKG))
    if "result=1" in out:
        return True
    return _is_rc_ok(sh_adb("pgrep -f '[s]hizuku_(plus_)?server'")[0])


def _shizuku_state(status_out=None):
    if status_out is None:
        _rc, status_out = sh_adb(
            "am broadcast -a %s.HEADLESS_STATUS -n %s 2>/dev/null" % (SHIZUKU_PKG, _SHIZUKU_RECEIVER)
        )
    if "result=1" in status_out:
        return "up"
    if _is_rc_ok(sh_adb("pgrep -f '[s]hizuku_(plus_)?server'")[0]):
        return "up"
    return "starting" if "result=0" in status_out else "down"


def shizuku_auth_unanswered(status_out):
    """True when a HEADLESS_STATUS reply carries the unanswered-dialog marker."""
    return type(status_out) is str and SHIZUKU_AUTH_UNANSWERED in status_out


def shizuku_start_withheld(start_out):
    """True when a HEADLESS_START reply says the start was withheld (result 4)."""
    out = start_out if type(start_out) is str else ""
    return SHIZUKU_AUTH_UNANSWERED in out or re.search(r"\bresult=4\b", out) is not None


def _send_headless_start():
    """Plain HEADLESS_START (never `--ez force true`): "sent" or "withheld"."""
    _rc, out = sh_adb("am broadcast -a %s.HEADLESS_START -n %s" % (SHIZUKU_PKG, _SHIZUKU_RECEIVER))
    return "withheld" if shizuku_start_withheld(out) else "sent"


def note_shizuku_auth(auth):
    """Log a change of the unanswered-dialog state once, not every pass."""
    if auth not in ("ok", "unanswered"):
        return
    path = os.path.join(STG, "state", "shizuku-auth")
    try:
        previous = _safe_read_text(path, max_bytes=_MAX_SMALL_FILE_BYTES).strip() or "ok"
    except (OSError, ValueError):
        previous = "ok"
    if auth == previous:
        return
    try:
        _safe_atomic_write_text(path, auth + "\n", mode=_PRIVATE_FILE_MODE)
    except (OSError, ValueError):
        pass
    if auth == "unanswered":
        log(SHIZUKU_START_WITHHELD_MSG, WARNING)
    else:
        log("Shizuku ADB authorisation dialog no longer unanswered; HEADLESS_START resumes", NOTICE)


_native_start = {"tried": False}


def _peer_help_lib():
    """stayturgid_peer_help, deployed beside this script; owns the direct starter."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import stayturgid_peer_help

    return stayturgid_peer_help


def start_shizuku_natively():
    """Run Shizuku's starter through this pass's privileged shell, at most once a pass.

    The starter runs from an adb shell that is already authorised and never
    goes through the manager app, so it offers Shizuku's key to nobody: the
    way up while HEADLESS_START is withheld. True when shizuku_server came up.
    """
    if _native_start["tried"]:
        return False
    _native_start["tried"] = True
    try:
        peer_help = _peer_help_lib()
    except ImportError:
        log("shizuku native start unavailable: stayturgid_peer_help.py is not deployed", WARNING)
        return False

    def shell(cmd, timeout):
        rc, out = sh_adb(cmd, timeout=timeout)
        return rc, out, ""

    ok, detail = peer_help.start_shizuku_native(shell)
    if ok:
        log(SHIZUKU_NATIVE_START_MSG, NOTICE)
    else:
        log(
            "shizuku native start failed (ADB authorisation dialog unanswered): " + _sanitize_log_text(detail),
            WARNING,
        )
    return ok


def repair_shizuku(status_out):
    """Restart stale Shizuku or start it once when it is fully down.

    Returns (state, start_sent, auth); auth is "unanswered" when Shizuku's
    authorisation dialog went unanswered. HEADLESS_START is then withheld and
    never retried or forced; the server is started natively instead.
    """
    unanswered = shizuku_auth_unanswered(status_out)
    state = _shizuku_state(status_out)
    restart_failed = False
    if state == "up":
        restarted = restart_stale_shizuku(auth_unanswered=unanswered)
        if restarted == "FAILED":
            state = _shizuku_state()
            restart_failed = True
        elif restarted == "restarted_native":
            unanswered = True
    if state == "down" and not restart_failed:
        if not unanswered:
            if _send_headless_start() != "withheld":
                return state, True, "ok"
            unanswered = True
        if start_shizuku_natively():
            state = "up"
    return state, False, "unanswered" if unanswered else "ok"


def _wait_shizuku(running, timeout):
    deadline = time.time() + timeout
    while _shizuku_running() != running:
        if time.time() >= deadline:
            return False
        time.sleep(1)
    return True


def _fmt_epoch(epoch):
    if not _is_strict_int(epoch) or epoch <= 0:
        return "unknown"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch))
    except (ValueError, OSError, OverflowError):
        return "unknown"


def restart_stale_shizuku(auth_unanswered=False):
    """Restart a Shizuku server that started before its APK was last updated.

    `adb install -r` kills the app's processes but not the uid-shell server,
    which keeps running the old code (2026-10-04, p7a and t2: an r2785 server
    under an r2787 APK for hours). Only an explicit "yes" from the probe acts;
    unknown never restarts. Requires the privileged shell.

    While Shizuku's authorisation dialog is unanswered the start half is the
    native starter (start_shizuku_natively), not a withheld HEADLESS_START.

    Returns "current", "unknown", "cooldown", "restarted", "restarted_native"
    or "FAILED".
    """
    stale, started, updated = shizuku_staleness()
    if stale != "yes":
        return "current" if stale == "no" else "unknown"
    detail = "server started %s, package updated %s" % (_fmt_epoch(started), _fmt_epoch(updated))
    now = time.time()
    last = 0.0
    try:
        parsed = _parse_finite_float(_safe_read_text(SHIZUKU_STALE_RESTART_STAMP, max_bytes=_MAX_SMALL_FILE_BYTES))
        if parsed is not None and parsed >= 0:
            last = parsed
    except (OSError, ValueError):
        last = 0.0
    if 0 <= now - last < SHIZUKU_STALE_RESTART_COOLDOWN_SEC:
        log("Shizuku server is still older than its package (%s); restart cooldown" % detail, WARNING)
        return "cooldown"
    # Stamped before acting, so a restart that hangs or fails still waits out the cooldown.
    try:
        _safe_atomic_write_text(SHIZUKU_STALE_RESTART_STAMP, str(int(now)), mode=_PRIVATE_FILE_MODE)
    except (OSError, ValueError):
        pass
    sh_adb("am broadcast -a %s.HEADLESS_STOP -n %s" % (SHIZUKU_PKG, _SHIZUKU_RECEIVER))
    if not _wait_shizuku(False, SHIZUKU_STOP_TIMEOUT):
        # HEADLESS_STOP answers NOT_RUNNING when the manager has lost track of
        # the server; it runs as uid shell, so this shell can end it.
        sh_adb("pkill -f '[s]hizuku_(plus_)?server'")
        if not _wait_shizuku(False, SHIZUKU_STOP_TIMEOUT):
            log("stale Shizuku server did not stop (HEADLESS_STOP, then SIGTERM) (%s)" % detail, ERR)
            return "FAILED"
    if auth_unanswered or _send_headless_start() == "withheld":
        if not start_shizuku_natively():
            log("stale Shizuku server stopped but did not come back after a native start (%s)" % detail, ERR)
            return "FAILED"
        log("restarted stale Shizuku server natively (%s)" % detail, NOTICE)
        return "restarted_native"
    if not _wait_shizuku(True, SHIZUKU_START_TIMEOUT):
        log("stale Shizuku server stopped but did not come back after HEADLESS_START (%s)" % detail, ERR)
        return "FAILED"
    log("restarted stale Shizuku server (%s)" % detail, NOTICE)
    return "restarted"


def read_device_profile():
    for path in (
        os.path.join(SD, "state", "device.json"),
        os.path.join(STG, "state", "device.json"),
    ):
        try:
            return _safe_read_json_dict(path)
        except (OSError, ValueError):
            continue
    return {}


def privileged_shell_expected():
    """Fire OS and split-storage hosts use Mac adb, not Termux loopback 5555."""
    prof = read_device_profile()
    if prof.get("privilegedShellExpected") is False:
        return False
    if prof.get("privilegedShellExpected") is True:
        return True
    home_root = HOME.rstrip("/")
    if SD == HOME or (home_root and SD.startswith(home_root + "/")) or "/com.termux/" in SD:
        return False
    return True


def _device_command(args, have_sh=False, timeout=15):
    """Run a fixed Android shell command, preferring localhost adbd."""
    if have_sh:
        try:
            cmd = _validate_run_args(args)
        except ValueError:
            return 126, ""
        return sh_adb(" ".join(shlex.quote(arg) for arg in cmd), timeout=timeout)
    return run(args, timeout=timeout)


def _tailscale_installed(have_sh=False):
    rc, out = _device_command(["pm", "path", TAILSCALE_PACKAGE], have_sh)
    return _is_rc_ok(rc) and "package:" in out


def _tailscale_runtime_up(have_sh=False):
    """Require both a tunnel interface and Tailscale control-plane reachability.

    The tunnel-interface check must run under the device shell (uid 2000 via
    localhost adbd), not this Termux process: the Termux app uid cannot read
    ``/proc/net/dev`` on modern Android (SELinux restricts ``/proc/net``
    per-uid), so the old direct read always failed with EACCES -> tunnel read as
    absent -> runtime reported "down" every cycle -> the foreground activity
    fallback fired ~every 15 min even with a perfectly healthy tunnel. The
    native agent reads the same file fine precisely because it runs as uid 2000.

    Without a privileged shell (``have_sh=False`` — Fire OS/split-storage
    hosts where ``STAYTURGID_NO_LOCAL_ADB=1`` and localhost:5555 is not the
    privileged-shell mechanism at all, or any host that has momentarily lost
    port 5555), ``sh_adb`` has no uid-2000 shell to reach and would always
    fail — the exact same false-"down" failure mode described above, just via
    an unreachable path instead of an EACCES read. Returns ``None`` ("cannot
    verify") instead of ``False`` in that case, so callers don't mistake
    "couldn't check" for "confirmed down" and fire disruptive repairs
    (foregrounding Tailscale's UI) against a tunnel that is actually healthy.
    Confirmed live on hd8 (2026-07-31): the Shizuku-privileged on-device
    comonitor probe reported tailscale up at the same moment this check, run
    without a shell, could only ever read "down" — a guaranteed false
    negative, not a real outage.
    """
    if not have_sh:
        return None
    # Android assigns whatever TUN index is free when Tailscale's VpnService
    # connects, not always tun0 — s24 and t2e both allocate tun1. Match any
    # tunN (busybox/toybox grep -E supports ERE character classes), not just
    # tun0; excludes tunl0 (IP-IP tunnel kernel module, never a VPN) since a
    # letter follows "tun" there instead of a digit.
    rc, out = sh_adb("grep -oE '(tailscale0|tun[0-9]+)' /proc/net/dev 2>/dev/null | sort -u")
    tunnel = _is_rc_ok(rc) and bool(out.strip())
    return tunnel and _is_rc_ok(run(["ping", "-c", "2", "-W", "3", TAILSCALE_CONTROL_HOST], timeout=8)[0])


def _tailscale_policy_up(have_sh=False):
    """Returns ``None`` ("cannot verify") instead of ``False`` when
    ``have_sh`` is false: Android's ``settings get/put secure ...`` requires
    shell-level privilege to resolve the current user
    (``INTERACT_ACROSS_USERS``); an unprivileged Termux process always throws
    a SecurityException there, which would otherwise look indistinguishable
    from a genuinely misconfigured policy. See ``_tailscale_runtime_up``.
    """
    if not have_sh:
        return None
    app = _device_command(["settings", "get", "secure", "always_on_vpn_app"], have_sh)[1].strip()
    lockdown = _device_command(["settings", "get", "secure", "always_on_vpn_lockdown"], have_sh)[1].strip()
    return app == TAILSCALE_PACKAGE and lockdown == "0"


def _tailscale_status(have_sh=False):
    """Return normalized runtime and always-on policy states.

    Reports "unknown" (not "down") when ``have_sh`` is false — neither check
    can be verified from an unprivileged Termux process, so treating that as
    "down" would be a false negative, not a real finding.
    """
    if read_device_profile().get("tailscaleEnabled") is False:
        return "skip", "skip"
    if not _tailscale_installed(have_sh):
        return "skip", "skip"
    runtime_up = _tailscale_runtime_up(have_sh)
    policy_up = _tailscale_policy_up(have_sh)
    runtime = "unknown" if runtime_up is None else ("up" if runtime_up else "down")
    policy = "unknown" if policy_up is None else ("up" if policy_up else "down")
    return runtime, policy


def _wait_for_tailscale(attempts=3, have_sh=False):
    for _ in range(attempts):
        time.sleep(2)
        if _tailscale_runtime_up(have_sh):
            return True
    return False


def _previous_repair_field(key):
    """Read a field from the previous cycle's repair status in state.json."""
    try:
        data = _safe_read_json_dict(STATE_JSON)
        repair_data = data.get("repair")
        return repair_data.get(key) if type(repair_data) is dict else None
    except (OSError, ValueError):
        return None


def ensure_tailscale(have_sh=False):
    """Restore always-on policy and request runtime reconnect when possible.

    Tailscale's exported CONNECT_VPN receiver is the supported headless path.
    If it cannot restore the tunnel, report the failure for an operator rather
    than launching MainActivity over the current foreground app (#199). Never
    report repair unless both policy and runtime verify healthy.

    Every check and repair action below requires a privileged (uid 2000)
    shell — the settings get/put calls throw SecurityException without one,
    and the tunnel-interface read needs uid 2000 to see ``/proc/net/dev``.
    Without one (``have_sh=False``: Fire OS/split-storage hosts with
    ``STAYTURGID_NO_LOCAL_ADB=1``, or a host that's momentarily lost
    localhost:5555), every one of those calls is guaranteed to fail — not
    because Tailscale is down, but because this process cannot see it.
    Returns "unknown" and does nothing in that case, rather than reporting a
    false "FAILED" against a tunnel that may be perfectly healthy (confirmed
    live on hd8, 2026-07-31: see ``_tailscale_runtime_up``).
    """
    if read_device_profile().get("tailscaleEnabled") is False:
        return "skip"
    if not _tailscale_installed(have_sh):
        return "skip"
    if not have_sh:
        return "unknown"

    _device_command(
        ["settings", "put", "secure", "always_on_vpn_app", TAILSCALE_PACKAGE],
        have_sh,
    )
    _device_command(
        ["settings", "put", "secure", "always_on_vpn_lockdown", "0"],
        have_sh,
    )
    policy_ok = _tailscale_policy_up(have_sh)
    if _tailscale_runtime_up(have_sh):
        if policy_ok:
            return "up"
        log("Tailscale runtime up but always-on policy repair FAILED", ERR)
        return "FAILED"

    _device_command(
        [
            "am",
            "broadcast",
            "--include-stopped-packages",
            "-a",
            TAILSCALE_CONNECT_ACTION,
            "-n",
            TAILSCALE_RECEIVER,
        ],
        have_sh,
    )
    restored = _wait_for_tailscale(have_sh=have_sh)
    if not restored:
        log(
            "Tailscale still down after CONNECT_VPN broadcast; leaving the foreground app untouched",
            NOTICE,
        )

    if restored and policy_ok:
        log("Tailscale runtime/policy restored", NOTICE)
        return "repaired"
    log(
        "Tailscale repair FAILED (runtime=%s policy=%s); unlocked operator action may be required"
        % ("up" if restored else "down", "up" if policy_ok else "down"),
        ERR,
    )
    return "FAILED"


# versionName is "ShizukuTendCF <upstream>.r<commit count>"; HEADLESS_STATUS
# carries it as "vShizukuTendCF 13.7.0.r2842". Upstream Shizuku also has an
# ".rNNNN" in its versionName, so the ShizukuTendCF prefix is required.
_SHIZUKU_TENDCF_VERSION_RE = re.compile(r"ShizukuTendCF\s+[0-9]+(?:\.[0-9]+)*\.r([0-9]+)\b")


def shizuku_tendcf_revision(text):
    """The rNNNN of a ShizukuTendCF versionName in *text*, or None."""
    if type(text) is not str:
        return None
    if len(text) > _MAX_SANITIZE_CHARS:
        text = text[:_MAX_SANITIZE_CHARS]
    match = _SHIZUKU_TENDCF_VERSION_RE.search(text)
    return _parse_strict_uint(match.group(1)) if match else None


def ensure_wireless_debugging():
    """Assess the localhost shell bridge and repair the toggle when possible.

    A responsive UID-2000 shell is functionally healthy even when Android 16
    reports the cosmetic ``adb_wifi_enabled=0`` value; Samsung and Pixel both
    exhibit that state. Android turns the toggle off on a Wi-Fi roam. A
    uid-2000 write turns it back on (t2e, Android 16, 2026-09-29). Handing
    that write to a running ShizukuTendCF does not: HEADLESS_START answers
    "Already running" and leaves the toggle off. One write per repair cycle
    is the rate limit. A pile of writes in the same moment is what stacks
    the network prompt; the 15-minute cycle is not that pile.
    Returns: 'up', 'repaired', 'FAILED', or 'NO_SHELL'.
    """
    # Try the settings check; if ADB is unreachable, attempt reconnect first.
    _rc, raw = sh_adb("settings get global adb_wifi_enabled")
    wifi = raw.strip()
    if wifi in ("null", ""):
        # ADB likely disconnected — reconnect and retry.
        if adb_connect() == "waiting":
            # main() reports the unanswered dialog; no shell is not a toggle fault.
            return "NO_SHELL"
        time.sleep(1)
        _rc, raw = sh_adb("settings get global adb_wifi_enabled")
        wifi = raw.strip()
    if wifi in ("1", "true"):
        return "up"
    if wifi in ("null", ""):
        log("wireless debugging: cannot reach shell (adb_wifi_enabled=%s)" % wifi, ERR)
        return "NO_SHELL"
    # Shell works, so adb is functionally up whatever the toggle says. Still
    # re-assert it: Android itself turns Wireless debugging off on every Wi-Fi
    # disconnect and BSSID roam ("Detected wifi network change. Disabling
    # adbwifi."), and a uid-2000 write brings it back on t2e (Android 16,
    # verified 2026-09-29). Where the write is blocked (some Pixel builds) it
    # is a harmless no-op and the live shell still counts as up.
    if _is_rc_ok(_rc):
        sh_adb("settings put global adb_wifi_enabled 1")
        if sh_adb("settings get global adb_wifi_enabled")[1].strip() in ("1", "true"):
            log("wireless debugging was off -> re-enabled adb_wifi_enabled")
            return "repaired"
        return "up"
    # Toggle reads 0 but shell responded — cosmetic false on Samsung/
    # some OneUI where adb_wifi_enabled is disconnected from the actual
    # Shizuku-opened port.  Don't touch the toggle.
    # Toggle is off — try to enable via settings put.
    sh_adb("settings put global adb_wifi_enabled 1")
    time.sleep(2)
    wifi2 = sh_adb("settings get global adb_wifi_enabled")[1].strip()
    if wifi2 in ("1", "true"):
        log("wireless debugging was off -> re-enabled adb_wifi_enabled")
        return "repaired"
    log("wireless debugging re-enable FAILED (adb_wifi_enabled=%s)" % wifi2, ERR)
    return "FAILED"


def duplicate_branch():
    """Another invocation holds the lock: read-only advisory probe, exit 0.
    Output goes only to log — never stdout, even when quiet mode is off."""
    sshd = "up" if (sshd_up() or sshd_listening()) else "unknown"
    # Match main() STATUS schema (et_cfg=) so parsers stay consistent.
    shizuku_auth = "unknown"
    if not privileged_shell_expected():
        port, sh, shizuku, wifi = "skip", False, "skip", "skip"
        shizuku_auth = "skip"
    elif privileged_shell():
        port, sh = "open", True
        _, shizuku_out = sh_adb(
            "am broadcast -a moe.shizuku.privileged.api.HEADLESS_STATUS -p moe.shizuku.privileged.api 2>/dev/null"
        )
        shizuku_auth = "unanswered" if shizuku_auth_unanswered(shizuku_out) else "ok"
        if "result=1" in shizuku_out:
            shizuku = "up"
        else:
            shizuku_rc, _ = sh_adb("pgrep -f '[s]hizuku_(plus_)?server'")
            shizuku = "up" if _is_rc_ok(shizuku_rc) else "down"
        wifi = "up" if sh_adb("settings get global adb_wifi_enabled")[1].strip() in ("1", "true") else "down"
    else:
        # Port 5555 down — fall back to Termux-native pgrep for Shizuku.
        port, sh = "CLOSED_NO_SHELL", False
        rc, _ = run(["pgrep", "-f", "[s]hizuku_(plus_)?server"])
        shizuku = "up" if _is_rc_ok(rc) else "down"
        wifi = "unknown"
    # Contention path never mutates SSH config; report presence only.
    share = os.path.join(STG, "share", "ssh-config-control-et")
    if not _safe_file_exists_nofollow(share):
        et_cfg = "skip"
    else:
        conf = os.path.join(HOME, ".ssh", "config")
        existing = ""
        try:
            if _safe_file_exists_nofollow(conf):
                existing = _safe_read_text(conf, max_bytes=_MAX_CONFIG_BYTES)
        except (OSError, ValueError):
            existing = ""
        et_cfg = "up" if "STAYTURGID-CONTROL-ET" in existing and "IdentityFile" in existing else "down"
    tailscale, tailscale_policy = _tailscale_status(have_sh=sh)
    status = (
        "STATUS port=%s shizuku=%s sshd=%s shell=%s wifi=%s tailscale=%s tailscale_policy=%s et_cfg=%s os_release=skip pkg_upgrade=skip auto_profile=skip shizuku_profile=skip device_profile=skip env=skip shizuku_auth=%s"
        % (
            port,
            shizuku,
            sshd,
            "yes" if sh else "no",
            wifi,
            tailscale,
            tailscale_policy,
            et_cfg,
            shizuku_auth,
        )
    )
    log(status + " rc=0 (skipped-duplicate)")
    _write_status(status)


def acquire_lock():
    """Non-blocking exclusive lock. FLOCK_RC=1 is a test seam for the
    contention path (macOS test host has no flock(1)); real runs use fcntl."""
    if os.environ.get("FLOCK_RC") == "1":
        return None
    raw_fd = None
    lock_obj = None
    try:
        raw_fd = _open_file_nofollow(
            LOCKFILE,
            os.O_RDWR | os.O_CREAT,
            mode=_LOCKFILE_MODE,
            create_dirs=True,
            dir_mode=_PRIVATE_DIR_MODE,
            single_link=True,
        )
        fcntl.flock(raw_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.fchmod(raw_fd, _LOCKFILE_MODE)
        lock_obj = os.fdopen(raw_fd, "r+", encoding="utf-8")
        raw_fd = None
        return lock_obj
    except (OSError, ValueError):
        if lock_obj is not None:
            try:
                fcntl.flock(lock_obj, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                lock_obj.close()
            except OSError:
                pass
        elif raw_fd is not None:
            try:
                fcntl.flock(raw_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(raw_fd)
            except OSError:
                pass
        return None


def _release_lock(lock):
    if lock is None:
        return
    if hasattr(lock, "fileno"):
        try:
            fcntl.flock(lock, fcntl.LOCK_UN)
        except (OSError, ValueError):
            pass
    if hasattr(lock, "close"):
        try:
            lock.close()
        except (OSError, ValueError):
            pass


MAC_PATH_KEYWORDS = ("/Users/", "/opt/homebrew/", "/Library/Apple/", "/System/Cryptexes/")

PROFILES = [".profile", ".bashrc", ".bash_profile"]


CANONICAL_MIRROR = "https://packages-cf.termux.dev/apt/termux-main"
SSHD_SERVICE_DIR = PREFIX + "/var/service/sshd"


def ensure_sshd_down_file():
    """Remove a stale runsv ``down`` file that silently blocks sshd.

    The file is set by ``sv down sshd`` or manual troubleshooting.  When
    present, runsv refuses to start sshd even after a reboot.  Returns
    ``repaired`` when removed, ``up`` when clean.
    """
    down = os.path.join(SSHD_SERVICE_DIR, "down")
    if not _safe_file_exists_nofollow(down):
        return "up"
    try:
        _safe_unlink_nofollow(down)
        log("removed stale sshd down file -> runsv can start sshd")
        return "repaired"
    except (OSError, ValueError):
        return "FAILED"


def ensure_shell_profile_path():
    """Remove Mac-style PATH lines from Termux shell profiles.

    A leaked Mac PATH replaces the Termux prefix, breaking pkg/apt and
    every Termux binary.  Returns 'repaired' when a line was fixed,
    'up' when clean, 'skip' when nothing to check.
    """
    try:
        safe_prefix = _validate_path_string(PREFIX, label="PREFIX", reject_tilde=True)
    except ValueError:
        return "skip"
    if any(ch in _SHELL_UNSAFE_PATH_CHARS for ch in safe_prefix):
        log("shell profile repair skipped: unsafe characters in PREFIX", WARNING)
        return "skip"
    fixed = 0
    for rel in PROFILES:
        path = os.path.join(HOME, rel)
        try:
            if not _safe_file_exists_nofollow(path):
                continue
            lines = _safe_read_text(path, max_bytes=_MAX_CONFIG_BYTES).splitlines(keepends=True)
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        new = []
        changed = False
        for line in lines:
            stripped = line.strip()
            if (stripped.startswith("export PATH=") or stripped.startswith("PATH=")) and any(
                kw in stripped for kw in MAC_PATH_KEYWORDS
            ):
                new.append('export PATH="$HOME/bin:%s/bin:%s/sbin:$PATH"\n' % (safe_prefix, safe_prefix))
                changed = True
            else:
                new.append(line)
        if changed:
            try:
                _safe_atomic_write_text(path, "".join(new), mode=_PUBLIC_FILE_MODE)
                fixed += 1
                log("shell profile %s PATH was broken (Mac paths) -> repaired" % path)
            except (OSError, ValueError):
                pass
    if fixed:
        return "repaired"
    if any(_safe_file_exists_nofollow(os.path.join(HOME, r)) for r in PROFILES):
        return "up"
    return "skip"


def ensure_termux_mirror():
    """Re-pin the Termux mirror after a random mirror change by pkg update.

    pkg update selects a random mirror and rewrites sources.list.  The
    canonical CDN (packages-cf.termux.dev) is the most reliable.
    Returns 'repaired' when the mirror was changed, 'up' when already
    correct, 'FAILED' when unwritable.
    """
    sources = os.path.join(PREFIX, "etc", "apt", "sources.list")
    expected = "deb %s stable main\n" % CANONICAL_MIRROR
    try:
        try:
            current = _safe_read_text(sources, max_bytes=_MAX_CONFIG_BYTES)
        except FileNotFoundError:
            current = ""
        if current == expected:
            return "up"
    except (OSError, ValueError):
        return "FAILED"
    try:
        _safe_atomic_write_text(sources, expected, mode=_PUBLIC_FILE_MODE)
        run(["apt-get", "update", "-y"], timeout=30)
        log(
            "Termux mirror re-pinned from %s -> %s"
            % (current.strip().split()[1] if len(current.split()) > 1 else "absent", CANONICAL_MIRROR)
        )
        return "repaired"
    except (OSError, ValueError):
        return "FAILED"


def ensure_control_et_ssh_config():
    """Restore phone→Mac ET Host block from deploy share if markers missing.

    Deploy plants ~/.stayturgid/share/ssh-config-control-et. Cheap no-op when
    inventory never shipped the fragment.
    """
    share = os.path.join(STG, "share", "ssh-config-control-et")
    conf = os.path.join(HOME, ".ssh", "config")
    if not _safe_file_exists_nofollow(share):
        return "skip"
    try:
        fragment = _safe_read_text(share, max_bytes=_MAX_CONFIG_BYTES).strip()
    except (OSError, ValueError):
        return "skip"
    if not fragment or "Host " not in fragment or _has_forbidden_chars(fragment, allow_newlines_tabs=True):
        return "skip"
    # Ansible blockinfile marker "# {mark} STAYTURGID-CONTROL-ET"
    alt_begin = "# BEGIN STAYTURGID-CONTROL-ET"
    alt_end = "# END STAYTURGID-CONTROL-ET"
    try:
        try:
            existing = _safe_read_text(conf, max_bytes=_MAX_CONFIG_BYTES)
        except FileNotFoundError:
            existing = ""
    except (OSError, ValueError) as e:
        log("control-ET ssh config read FAILED: %s" % _sanitize_log_text(e))
        return "FAILED"
    # Older deployments wrote an unmarked Mac block before the managed block.
    # OpenSSH keeps the first value for each option, so that stale block wins
    # and silently routes ET to the old hostname/key. Remove only that known
    # legacy block; preserve all unrelated SSH configuration.
    cleaned = _strip_legacy_control_et_block(existing)
    has_managed = "STAYTURGID-CONTROL-ET" in cleaned and "IdentityFile" in cleaned
    if has_managed:
        if cleaned == existing:
            return "up"
        try:
            _safe_atomic_write_text(conf, cleaned, mode=_PRIVATE_FILE_MODE)
            log("stale legacy control-ET ssh config removed")
            return "repaired"
        except (OSError, ValueError) as e:
            log("control-ET legacy ssh config cleanup FAILED: %s" % _sanitize_log_text(e))
            return "FAILED"
    block = "%s\n%s\n%s\n" % (alt_begin, fragment, alt_end)
    try:
        existing = cleaned
        if existing and not existing.endswith("\n"):
            existing += "\n"
        # Drop a stale partial Host mac without our markers
        _safe_atomic_write_text(conf, existing + block, mode=_PRIVATE_FILE_MODE)
        log("control-ET ssh config restored from share")
        return "repaired"
    except (OSError, ValueError) as e:
        log("control-ET ssh config restore FAILED: %s" % _sanitize_log_text(e))
        return "FAILED"


OS_RELEASE_PATH = os.path.join(PREFIX, "etc", "os-release")
OS_RELEASE_CONTENT = (
    'NAME="Termux"\n'
    "ID=termux\n"
    "ID_LIKE=android\n"
    'PRETTY_NAME="Termux (Android)"\n'
    'VERSION_ID="1"\n'
    'HOME_URL="https://termux.dev/"\n'
)


def ensure_os_release():
    """Re-create Termux userland metadata at $PREFIX/etc/os-release if missing."""
    try:
        if _safe_read_text(OS_RELEASE_PATH, max_bytes=_MAX_CONFIG_BYTES).strip():
            return "present"
    except (OSError, ValueError):
        pass
    try:
        _safe_atomic_write_text(OS_RELEASE_PATH, OS_RELEASE_CONTENT, mode=_PUBLIC_FILE_MODE)
        log("os-release was missing — re-created")
        return "repaired"
    except (OSError, ValueError) as e:
        log("os-release re-create FAILED: %s" % _sanitize_log_text(e))
        return "FAILED"


PKG_UPGRADE_STAMP = os.path.join(STG, "state", "pkg-upgrade.stamp")
PKG_UPGRADE_LOW_HOURS = range(3, 6)  # 3am-5am local device time


def ensure_pkg_upgrade_daily():
    """Run pkg upgrade at most once per day, during low-activity hours.

    Checks a timestamp file: if >24h since last successful upgrade AND the
    current hour is in a low-activity window (3-5am) OR the stamp is very old
    (>48h), runs pkg update + upgrade. Records success/failure so the next
    cycle retries if needed.
    """
    now_ts = time.time()
    now_hour = time.localtime(now_ts).tm_hour
    stamp_text = None
    try:
        stamp_text = _safe_read_text(PKG_UPGRADE_STAMP, max_bytes=_MAX_SMALL_FILE_BYTES)
    except (OSError, ValueError):
        stamp_text = None

    last_ts = None
    if stamp_text is not None:
        first_line = stamp_text.strip().split("\n", 1)[0]
        if first_line.startswith("ok "):
            parsed = _parse_finite_float(first_line.split(" ", 1)[1])
            if parsed is not None and parsed >= 0:
                last_ts = parsed
                age_hours = (now_ts - last_ts) / 3600.0
                if 0 <= age_hours < 24:
                    return "up"

    # Only run during low-activity hours (3-5am), or if very stale (>48h).
    if now_hour not in PKG_UPGRADE_LOW_HOURS:
        if stamp_text is None:
            return "waiting"
        if last_ts is not None:
            age_hours = (now_ts - last_ts) / 3600.0
            if 0 <= age_hours < 48:
                return "waiting"

    log("daily pkg upgrade: running update + full-upgrade")
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    try:
        # pkg update (non-fatal — indexes may already be fresh)
        subprocess.run(
            ["pkg", "update", "-y"],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
            timeout=120,
            close_fds=True,
            env=env,
        )
        p = subprocess.run(
            [
                "apt-get",
                "-y",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                "full-upgrade",
            ],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=600,
            close_fds=True,
            env=env,
        )
        rc = p.returncode if type(p.returncode) is int else 126
    except subprocess.TimeoutExpired:
        log("daily pkg upgrade TIMEOUT")
        return "FAILED"
    except Exception as e:
        log("daily pkg upgrade ERROR: %s" % _sanitize_log_text(e))
        return "FAILED"

    if _is_rc_ok(rc):
        try:
            _safe_atomic_write_text(PKG_UPGRADE_STAMP, "ok %s\n" % now_ts, mode=_PRIVATE_FILE_MODE)
        except (OSError, ValueError):
            pass
        log("daily pkg upgrade succeeded")
        return "repaired"
    else:
        log("daily pkg upgrade FAILED rc=%d" % rc)
        return "FAILED"


# --- On-device fallback anomaly detection (issue: central-logging gap, 2026-07-31) ---
#
# fleet_health_monitor.py now ships new ERR/WARNING watchdog.log lines to
# stats/OpenObserve every SSH probe cycle — but that whole path (Mac reachable
# over SSH/Tailscale, OpenObserve up) can be down at exactly the moment a
# device is unhealthy. This is the fallback that doesn't depend on any of it:
# count our own recent ERR lines and, past a threshold, poke the operator
# directly via termux-notification. Deliberately simple — a counter + a
# threshold, not a general anomaly detector.
ERROR_RATE_WINDOW_SEC = 3600  # rolling window: last hour
# ensure_tailscale (and other checks) log a fresh ERR every repair cycle
# (STAYTURGID_INTERVAL_SEC: 900s as deployed by the termux_userland role;
# start_adb.py falls back to 300s only when it is unset) they still see the same
# failure, so a *sustained* problem produces ~4 ERR lines/hour. Threshold=3
# (~30-45 min of consecutive failing cycles at 900s) is high enough that one or two
# transient blips don't page a human, low enough to catch a real outage well
# before the old "nobody happened to SSH in today" discovery path.
ERROR_RATE_THRESHOLD = 3
ERROR_RATE_NOTIFY_COOLDOWN_SEC = 3600  # re-notify at most once/hour while still bad
ERROR_RATE_NOTIFY_STAMP = os.path.join(STG, "state", "watchdog-error-rate-notify")


def _parse_watchdog_line_epoch(line):
    """Return epoch seconds for a 'YYYY-MM-DD HH:MM:SS [repair] ...' line, or None."""
    if type(line) is not str or len(line) < 19:
        return None
    try:
        return datetime.datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S").timestamp()
    except (ValueError, OverflowError):
        return None


def count_recent_watchdog_errors(path=None, now=None, window_sec=ERROR_RATE_WINDOW_SEC):
    """Count '[repair] ERR:' lines within window_sec of now in watchdog.log.

    path/now are injectable for tests; production calls use SDLOG/real time.
    """
    target = os.fspath(path) if path is not None else SDLOG
    now = now if now is not None else time.time()
    count = 0
    try:
        lines = _safe_read_text(target, max_bytes=_MAX_LOG_READ_BYTES, from_tail=True, errors="replace").splitlines()
    except (OSError, ValueError):
        return 0
    for line in lines:
        if "[repair] ERR:" not in line:
            continue
        epoch = _parse_watchdog_line_epoch(line)
        if epoch is None:
            continue
        if 0 <= now - epoch <= window_sec:
            count += 1
    return count


def _home_relative(path):
    """``~/...`` form of a path under HOME, as the operator would type it in Termux."""
    if path == HOME or path.startswith(HOME.rstrip("/") + "/"):
        return "~" + path[len(HOME.rstrip("/")) :]
    return path


def maybe_notify_error_rate(tapi_module=None):
    """termux-notification fallback for when the Mac pipe might be unreachable too.

    Uses ONLY the safe termux_api wrapper (control/lib/termux_api.py, deployed
    to ~/.stayturgid/lib) — never a bare subprocess call to termux-notification.
    A bare timeout+kill on a termux-api client causes a loud "Error in
    ResultReturner" toast (the exact bug already fixed once this session, in
    start_adb.py) — termux_api.notify()/run_ff() orphan instead of killing so
    the socket can still complete.

    Returns "ok" (below threshold), "cleared" (recovered, notification removed),
    "cooldown" (already notified recently), or "notified".
    """
    count = count_recent_watchdog_errors()
    if count < ERROR_RATE_THRESHOLD:
        if _safe_file_exists_nofollow(ERROR_RATE_NOTIFY_STAMP):
            tapi = tapi_module
            if tapi is None:
                try:
                    import stayturgid_shell as _sh

                    _sh.ensure_lib_path()
                    import termux_api as tapi
                except ImportError:
                    tapi = None
            if tapi is not None:
                # The id is a positional argument. `--id` is termux-notification's
                # flag; termux-notification-remove rejects it and removes nothing.
                removed = tapi.notify(["termux-notification-remove", "stayturgid-error-rate"])
                if removed is None or not _is_rc_ok(removed.returncode):
                    return "ok"
                try:
                    _safe_unlink_nofollow(ERROR_RATE_NOTIFY_STAMP)
                except (OSError, ValueError):
                    pass
                log("watchdog error-rate fallback: recovered — cleared the repeated-errors notification")
                return "cleared"
        return "ok"
    last = 0.0
    try:
        parsed = _parse_finite_float(_safe_read_text(ERROR_RATE_NOTIFY_STAMP, max_bytes=_MAX_SMALL_FILE_BYTES))
        if parsed is not None and parsed >= 0:
            last = parsed
    except (OSError, ValueError):
        last = 0.0
    now = time.time()
    if 0 <= now - last < ERROR_RATE_NOTIFY_COOLDOWN_SEC:
        return "cooldown"

    tapi = tapi_module
    if tapi is None:
        try:
            import stayturgid_shell as _sh

            _sh.ensure_lib_path()
            import termux_api as tapi
        except ImportError:
            tapi = None
    if tapi is not None:
        tapi.notify(
            [
                "termux-notification",
                "--id",
                "stayturgid-error-rate",
                "--title",
                "stayturgid: repeated errors",
                "--content",
                "%d repair ERR lines in the last hour - check %s" % (count, _sanitize_log_text(_home_relative(LOG))),
            ]
        )
    log(
        "watchdog error-rate fallback: %d ERR lines in last %ds — notified operator (Mac pipe may be down too)"
        % (count, ERROR_RATE_WINDOW_SEC),
        WARNING,
    )
    try:
        _safe_atomic_write_text(ERROR_RATE_NOTIFY_STAMP, str(int(now)), mode=_PRIVATE_FILE_MODE)
    except (OSError, ValueError):
        pass
    return "notified"


def main():
    _validate_home_value(HOME)
    _validate_path_string(TMPDIR, label="TMPDIR", reject_tilde=True)
    _validate_path_string(PREFIX, label="PREFIX", reject_tilde=True)
    try:
        tmp_fd = _open_dir_nofollow(TMPDIR, create=True, mode=_PRIVATE_DIR_MODE)
        os.close(tmp_fd)
    except (OSError, ValueError):
        pass

    lock = acquire_lock()
    if lock is None:
        return duplicate_branch()

    try:
        trim_log(LOG)
        trim_log(SDLOG)
        if os.path.normpath(SDLOG) != os.path.normpath(SDCARD_WATCHDOG_LOG):
            trim_log(SDCARD_WATCHDOG_LOG)
        rc = 0

        # --- 1. sshd ---
        ensure_sshd_down_file()
        if sshd_up():
            sshd = "up"
        else:
            if not sshd_listening():
                if not sv_up_sshd():
                    run(["sshd"])
            time.sleep(2)
            if sshd_up():
                sshd = "restarted"
                log("sshd was down -> restarted")
            else:
                sshd = "FAILED"
                rc = 1
                log("sshd restart FAILED")

        # --- 2. privileged shell via Shizuku's adbd on localhost:5555 ---
        expect_shell = privileged_shell_expected()
        # Proactively enable wireless debugging *before* the privileged-shell
        # probe so a disabled toggle is caught and repaired even when 5555 was
        # temporarily down.  On Fire OS this will return NO_SHELL (Mac must
        # re-enable), but on Samsung/Pixel it self-heals immediately.
        if expect_shell:
            wifi = ensure_wireless_debugging()
        else:
            wifi = "skip"
        if not expect_shell:
            have_sh = False
            port = "skip"
            shizuku = "skip"
            wifi = "skip"
        elif privileged_shell():
            have_sh = True
            port = "open"
            _rc, cur = sh_adb("getprop service.adb.tcp.port")
            if cur.strip() != "5555":
                sh_adb("setprop service.adb.tcp.port 5555")  # keep 5555 sticky
            # wifi already set by proactive ensure_wireless_debugging() above
        else:
            have_sh = False
            port = "CLOSED_NO_SHELL"
            wifi = "unknown"
            rc = 1
            if adb_auth_waiting():
                log(
                    _shell_lib().ADB_AUTH_WAITING_MSG
                    + " (localhost:5555 not reconnected; accept the prompt on the phone)",
                    WARNING,
                )
            else:
                log("5555 CLOSED / no privileged shell — escalate to native-agent catastrophic repair or reboot", ERR)

        shizuku_start_sent = False
        shizuku_auth = "skip" if not expect_shell else "unknown"
        # --- 3. shizuku (via privileged shell; watchdog handles restart) ---
        if expect_shell and have_sh:
            _, shizuku_out = sh_adb(
                "am broadcast -a moe.shizuku.privileged.api.HEADLESS_STATUS "
                "-n moe.shizuku.privileged.api/af.shizuku.manager.receiver.HeadlessStartStopReceiver 2>/dev/null"
            )
            _native_start["tried"] = False
            shizuku, shizuku_start_sent, shizuku_auth = repair_shizuku(shizuku_out)
            note_shizuku_auth(shizuku_auth)
            if shizuku == "down":
                rc = 1
                log("shizuku_server not running (adb shell still reachable)", WARNING)
        elif expect_shell:
            # Port 5555 is down — can't use adb shell, so we're on Termux's own
            # unprivileged UID. Only pgrep-based liveness detection is possible;
            # this used to also try `am broadcast HEADLESS_START`, but that
            # receiver requires INTERACT_ACROSS_USERS_FULL (a signature/
            # privileged permission Termux can never hold — confirmed via a live
            # Permission Denial in logcat, meaning this call has been silently
            # failing since the feature was added). Removed rather than fixed:
            # confirmed via two independent reviews that no securely-pinned
            # version of that broadcast recovers anything the native agent's own
            # privileged Shizuku-UserService path, or an adb-shell-based Mac
            # trigger (when a transport is reachable), don't already cover. See
            # docs/operations/sessions/session-2026-07-25-k1-verification.md.
            shizuku_rc, _ = run(["pgrep", "-f", "[s]hizuku_(plus_)?server"])
            if _is_rc_ok(shizuku_rc):
                shizuku = "up"
                # Shizuku is up, so its installed rish client can restore TCP
                # adbd headlessly. Never launch FleetProfileActivity here: that
                # foregrounds Shizuku over the operator's current app (#199).
                rish = os.path.join(STG, "bin", "rish")
                if adb_auth_waiting():
                    # 5555 is open and adbd is showing the dialog. Restarting it
                    # drops that connection, and adb's automatic re-dial raises
                    # another dialog on top.
                    pass
                elif _safe_file_exists_nofollow(rish) and os.access(rish, os.X_OK) and not rish.startswith("-"):
                    log("shizuku_server running but port 5555 closed — restoring via rish", WARNING)
                    run([rish, "-c", "setprop service.adb.tcp.port 5555; setprop ctl.restart adbd"])
                    time.sleep(1)
                else:
                    log("shizuku_server running but port 5555 closed and rish is unavailable — cannot restore", WARNING)
                # Re-check if the profile re-apply alone was enough.
                if not adb_auth_waiting() and privileged_shell():
                    have_sh = True
                    port = "open"
                    log("port 5555 restored via fleet profile re-apply from Termux", NOTICE)
            else:
                shizuku = "down"
                log(
                    "shizuku_server NOT running and no privileged shell available — "
                    "cannot restart from Termux (needs adb shell or the on-device "
                    "watchdog, which needs shizuku_server to have been up at least "
                    "once already); escalate to native-agent/USB/physical recovery",
                    ERR,
                )

        if expect_shell and have_sh:
            # Run after the closed-port recovery above, so every pass that obtains
            # uid shell verifies the detached loop rather than only the passes that
            # entered with a working transport.
            watchdog_status = ensure_shizuku_watchdog()
            if watchdog_status.startswith("spawn FAILED"):
                log("shizuku watchdog: " + watchdog_status, ERR)
                rc = 1
            elif watchdog_status != "already running":
                log("shizuku watchdog: " + watchdog_status, INFO if watchdog_status == "spawned" else WARNING)

        # --- 4. Shell profile PATH (remove leaked Mac PATH that breaks pkg/apt) ---
        ensure_shell_profile_path()

        # --- 6. Termux mirror pin (re-pin after random mirror selection by pkg) ---
        ensure_termux_mirror()

        # --- 7. phone→Mac Eternal Terminal SSH config (share-backed self-heal) ---
        et_cfg = ensure_control_et_ssh_config()

        # --- 7b. os-release (Termux userland metadata) ---
        os_release = ensure_os_release()

        # --- 7c. Daily pkg upgrade (once/24h, 3-5am; retries if phone was off) ---
        pkg_upgrade = ensure_pkg_upgrade_daily()

        # --- 7. Re-apply the Shizuku profile in case app data was cleared.
        # Shizuku uses its headless receiver when needed so unattended repair
        # never opens an app over the operator's foreground task.
        shizuku_profile = "skip"
        auto_profile = "skip"
        device_profile = "present"
        if expect_shell and have_sh:
            _, sf_out = sh_adb("[ -f /data/local/tmp/shizuku-fleet.json ] && echo ok || echo missing")
            if "missing" in sf_out:
                _, sf_out2 = sh_adb("[ -f /sdcard/Download/shizuku-fleet.json ] && echo ok || echo missing")
                if "ok" in sf_out2:
                    sf_out = sf_out2

            if "ok" in sf_out:
                shizuku_profile = "present"
                if shizuku_start_sent:
                    sh_adb("settings put global adb_wifi_enabled 1")
                    time.sleep(0.5)
                    shizuku_profile = "applied"
                    sh_adb("dumpsys deviceidle whitelist +moe.shizuku.privileged.api")
            else:
                shizuku_profile = "MISSING"
                log("shizuku-fleet.json is MISSING from /data/local/tmp/ and /sdcard/Download/ — re-deploy required")
            # device.json: using generic fallback loses tap coordinates.
            prof = read_device_profile()
            has_id = _is_nonempty_clean_str(prof.get("id"))
            has_comment = type(prof.get("_comment")) is str and bool(prof["_comment"].strip())
            if not has_id and not has_comment:
                device_profile = "MISSING"
        # --- 9. Env file presence (STAYTURGID_SD, NO_LOCAL_ADB, etc.) ---
        env_file = "present" if _safe_file_exists_nofollow(_ENV_FILE) else "MISSING"

        # --- 10. Tailscale runtime and non-lockdown always-on policy ---
        tailscale_repair = ensure_tailscale(have_sh=have_sh)
        tailscale, tailscale_policy = _tailscale_status(have_sh=have_sh)
        if tailscale_repair == "FAILED" or tailscale == "down" or tailscale_policy == "down":
            rc = 1

        # --- 11. Fallback anomaly detection: notify a human directly if this
        # cycle (or a recent one) is part of a sustained error spike, independent
        # of whether the Mac control node / OpenObserve is reachable at all.
        maybe_notify_error_rate()

        status = (
            "STATUS port=%s shizuku=%s sshd=%s shell=%s wifi=%s tailscale=%s tailscale_policy=%s et_cfg=%s os_release=%s pkg_upgrade=%s auto_profile=%s shizuku_profile=%s device_profile=%s env=%s shizuku_auth=%s"
            % (
                port,
                shizuku,
                sshd,
                "yes" if have_sh else "no",
                wifi,
                tailscale,
                tailscale_policy,
                et_cfg,
                os_release,
                pkg_upgrade,
                auto_profile,
                shizuku_profile,
                device_profile,
                env_file,
                shizuku_auth,
            )
        )
        log(status + " rc=%d" % rc)
        _write_status(status)
        return rc
    finally:
        _release_lock(lock)


if __name__ == "__main__":
    sys.exit(main())
