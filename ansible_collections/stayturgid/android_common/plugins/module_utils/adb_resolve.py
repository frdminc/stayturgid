# -*- coding: utf-8 -*-
"""Fleet ADB target resolution (control node).

Pure helpers shared by stayturgid.fdroid, stayturgid.play, and the adb_device
lookup plugin. Mirrors control/lib/stayturgid_device.py resolve_adb().
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import errno
import importlib
import ipaddress
import math
import os
import re
import socket
import stat
import sys
import unicodedata
import urllib.parse

try:
    _adb_timeout = importlib.import_module(
        "ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout"
    )
except ImportError:
    _mod_dir = os.path.dirname(os.path.abspath(__file__))
    if _mod_dir not in sys.path:
        sys.path.insert(0, _mod_dir)
    _adb_timeout = importlib.import_module("adb_timeout")

DEFAULT_FAST_TIMEOUT = _adb_timeout.DEFAULT_FAST_TIMEOUT
run_command_with_timeout = _adb_timeout.run_command_with_timeout

# adb connect to an unreachable host blocks for adb's own (long) timeout; probe
# the TCP port first so a down LAN/Tailscale endpoint fails fast.
CONNECT_PROBE_TIMEOUT = 1.5

_MAX_PATH_LEN = 4096
_MAX_DEVICES_CONF_BYTES = 1024 * 1024
_MAX_TIMEOUT_INT = 3600
_MAX_TIMEOUT_FLOAT = 3600.0
_MAX_SCHEME_LEN = 32
_MAX_UNQUOTE_ROUNDS = 4
_MAX_SCRUB_DEPTH = 4
_REDACTED = "[REDACTED]"

_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_DARWIN_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_FSYNC_IGNORED_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "EINVAL", None),
        getattr(errno, "EROFS", None),
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if code is not None
)

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MDNS_IPV4_PORT_RE = re.compile(r"(?<!\d)(\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})(?!\d)")

_PEM_BEGIN = "-----" + "BEGIN "
_PEM_END = "-----" + "END "
_AUTH_HDR_RE = re.compile(r"(?<![A-Za-z0-9])(?:proxy-)?authorization(\\?[\"'])?[ \t]*:", re.IGNORECASE)
_AUTH_CONT_RE = re.compile(r"[ \t]*[A-Za-z_][A-Za-z0-9_-]*=")
_URL_STOP_RE = re.compile(r"[\s<>\"'`\x00-\x1f\x7f]")
_BARE_STOP_RE = re.compile(r"[\s<>\"'`(),]")
_CONTROL_OR_ESC_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_QF_SPLIT_RE = re.compile(r"([?#&;])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+._-")
_ASCII_ALPHA = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

_SENSITIVE_PARAM_KEYS = frozenset(
    {
        "access_key",
        "access_token",
        "api_key",
        "api_token",
        "apikey",
        "aspsessionid",
        "auth",
        "auth_token",
        "authorization",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "bearer",
        "bot_token",
        "cfid",
        "cftoken",
        "client_secret",
        "code",
        "consumer_secret",
        "cookie",
        "cred",
        "credential",
        "credentials",
        "csrf_token",
        "gh_token",
        "github_token",
        "gitlab_token",
        "hmac",
        "id_token",
        "jsessionid",
        "jwt",
        "key",
        "nonce",
        "oauth",
        "oauth_consumer_key",
        "oauth_signature",
        "oauth_token",
        "oauth_verifier",
        "otp",
        "pass",
        "passphrase",
        "passwd",
        "password",
        "phpsessid",
        "pin",
        "private_key",
        "proxy_authorization",
        "pwd",
        "refresh_token",
        "sas",
        "secret",
        "session",
        "session_token",
        "sessionid",
        "sessid",
        "set_cookie",
        "sid",
        "sig",
        "signature",
        "signing_key",
        "slack_token",
        "sp",
        "sr",
        "sv",
        "token",
        "webhook_secret",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_api_key",
        "x_goog_credential",
        "x_goog_signature",
        "xsrf_token",
    }
)
_SENSITIVE_PARAM_PARTS = frozenset(
    {
        "apikey",
        "auth",
        "bearer",
        "cookie",
        "credential",
        "credentials",
        "jsessionid",
        "jwt",
        "passphrase",
        "passwd",
        "password",
        "phpsessid",
        "pwd",
        "secret",
        "sessionid",
        "sessid",
        "sig",
        "signature",
        "token",
    }
)
_SENSITIVE_PARAM_SUBSTRS = (
    "access_key",
    "api_key",
    "aspsessionid",
    "client_secret",
    "private_key",
    "security_token",
)
_TRIGGER_CHARS = ("=", "@", "://", ";", "?", "#", ":")


def _has_bad_unicode(value):
    if value.isascii():
        for ch in value:
            code = ord(ch)
            if code < 0x20 or code == 0x7F:
                return True
        return False
    for ch in value:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return True
        if unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            return True
    return False


def _validate_dir_path(raw):
    if type(raw) is not str:
        return None
    if not raw or len(raw) > _MAX_PATH_LEN:
        return None
    if not raw.startswith("/") or _has_bad_unicode(raw):
        return None
    if ".." in raw.split("/"):
        return None
    return raw


def _validate_conf_path(raw):
    validated = _validate_dir_path(raw)
    if validated is None or validated.endswith("/"):
        return None
    parts = validated.split("/")
    if not parts or parts[-1] in ("", ".", ".."):
        return None
    return validated


def _resolve_home_dir():
    if "HOME" in os.environ:
        return _validate_dir_path(os.environ["HOME"])
    try:
        import pwd

        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, KeyError, OSError, AttributeError):
        return None
    return _validate_dir_path(pw_dir)


def _default_devices_conf():
    home = _resolve_home_dir()
    if home is None:
        return None
    return _validate_conf_path(os.path.join(home, ".config", "stayturgid", "devices.conf"))


DEFAULT_DEVICES_CONF = _default_devices_conf() or ""


def devices_conf_path():
    """Return validated devices.conf path, or None when env is present-invalid."""
    if "STAYTURGID_DEVICES_CONF" in os.environ:
        return _validate_conf_path(os.environ["STAYTURGID_DEVICES_CONF"])
    return _default_devices_conf()


def _close_fd(fd):
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _fsync_tolerant(fd):
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _open_darwin_root_alias(root_fd, part, dir_flags):
    """Safely traverse macOS root symlinks (/var, /tmp, /etc -> private/<part>)."""
    if part not in _DARWIN_ROOT_ALIASES:
        return None
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        return None
    target = os.readlink(part, dir_fd=root_fd)
    if type(target) is not str or target not in ("private/%s" % part, "/private/%s" % part):
        return None
    priv_fd = None
    next_fd = None
    try:
        priv_fd = os.open("private", dir_flags, dir_fd=root_fd)
        priv_st = os.fstat(priv_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0 or (priv_st.st_mode & 0o022) != 0:
            return None
        next_fd = os.open(part, dir_flags, dir_fd=priv_fd)
        next_st = os.fstat(next_fd)
        if not stat.S_ISDIR(next_st.st_mode) or next_st.st_uid != 0:
            _close_fd(next_fd)
            next_fd = None
            return None
        if part == "tmp":
            if (next_st.st_mode & 0o022) != 0 and stat.S_IMODE(next_st.st_mode) != 0o1777:
                _close_fd(next_fd)
                next_fd = None
                return None
        elif (next_st.st_mode & 0o022) != 0:
            _close_fd(next_fd)
            next_fd = None
            return None
        result = next_fd
        next_fd = None
        return result
    finally:
        _close_fd(next_fd)
        _close_fd(priv_fd)


def _read_conf_text(conf_path):
    """Walk conf_path component-by-component with dir_fd + O_NOFOLLOW and bounded read."""
    parts = [p for p in conf_path.split("/") if p and p != "."]
    if not parts:
        return None
    dir_parts = parts[:-1]
    leaf = parts[-1]
    no_follow = os.O_NOFOLLOW
    non_block = os.O_NONBLOCK
    clo_exec = os.O_CLOEXEC
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | no_follow | non_block | clo_exec
    file_flags = os.O_RDONLY | no_follow | non_block | clo_exec

    cur_fd = None
    file_fd = None
    try:
        cur_fd = os.open("/", dir_flags)
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            return None
        for idx, part in enumerate(dir_parts):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if idx == 0 and sys.platform == "darwin" and exc.errno == errno.ELOOP:
                    next_fd = _open_darwin_root_alias(cur_fd, part, dir_flags)
                    if next_fd is None:
                        return None
                else:
                    return None
            if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                _close_fd(next_fd)
                return None
            prev_fd = cur_fd
            cur_fd = next_fd
            _close_fd(prev_fd)

        _fsync_tolerant(cur_fd)
        file_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_DEVICES_CONF_BYTES:
            return None

        chunks = []
        total = 0
        limit = _MAX_DEVICES_CONF_BYTES
        while True:
            chunk = os.read(file_fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                return None
        return b"".join(chunks).decode("utf-8")
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    finally:
        _close_fd(file_fd)
        _close_fd(cur_fd)


def device_row(alias, conf_path=None):
    """alias -> (usb_serial, tailscale_ip, lan_ip) or None."""
    if type(alias) is not str or not alias or _has_bad_unicode(alias):
        return None
    if conf_path is None:
        resolved = devices_conf_path()
    else:
        resolved = _validate_conf_path(conf_path)
    if resolved is None:
        return None
    text = _read_conf_text(resolved)
    if text is None:
        return None
    for raw_line in text.split("\n"):
        line = raw_line.strip(" \t")
        if not line or line.startswith("#") or _has_bad_unicode(line):
            continue
        parts = [p for p in line.replace("\t", " ").split(" ") if p]
        if parts and parts[0] == alias:
            return tuple((parts[1:] + ["-", "-", "-"])[:3])
    return None


def _validate_timeout(timeout):
    if type(timeout) is int:
        if timeout <= 0 or timeout > _MAX_TIMEOUT_INT:
            return None
        return timeout
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > _MAX_TIMEOUT_FLOAT:
            return None
        return timeout
    return None


def _parse_port_str(port_str):
    if type(port_str) is not str or not port_str or len(port_str) > 5:
        return None
    if port_str[0] == "0" or not (port_str.isascii() and port_str.isdigit()):
        return None
    port = int(port_str)
    if 1 <= port <= 65535:
        return port
    return None


def _is_valid_ipv4(host):
    if type(host) is not str or not host or not host.isascii():
        return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def _is_valid_ipv6(host):
    if type(host) is not str or not host or not host.isascii() or "%" in host:
        return False
    try:
        ipaddress.IPv6Address(host)
        return True
    except ValueError:
        return False


def _is_hex_literal(label):
    low = label.lower()
    if not low.startswith("0x") or len(low) <= 2:
        return False
    for ch in low[2:]:
        if ch not in "0123456789abcdef":
            return False
    return True


def _is_valid_host(host):
    if type(host) is not str or not host or len(host) > 253 or not host.isascii() or _has_bad_unicode(host):
        return False
    if host[0] in ("-", ".") or host[-1] == ".":
        return False
    if _is_valid_ipv4(host) or _is_valid_ipv6(host):
        return True
    labels = host.split(".")
    if len(labels) == 1 and _is_hex_literal(labels[0]):
        return False
    if labels[-1].isdigit():
        return False
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            return False
    return True


def _parse_endpoint(endpoint):
    if type(endpoint) is not str or not endpoint or not endpoint.isascii() or _has_bad_unicode(endpoint):
        return None
    if endpoint[0] == "[":
        close = endpoint.find("]")
        if close <= 1 or close + 2 >= len(endpoint) or endpoint[close + 1] != ":":
            return None
        host = endpoint[1:close]
        port = _parse_port_str(endpoint[close + 2 :])
        if port is None or not _is_valid_ipv6(host):
            return None
        return host, port
    if ":" not in endpoint:
        return None
    host, _sep, port_str = endpoint.rpartition(":")
    if ":" in host:
        return None
    port = _parse_port_str(port_str)
    if port is None or not _is_valid_host(host) or _is_valid_ipv6(host):
        return None
    return host, port


def _format_endpoint(host):
    if _is_valid_ipv6(host):
        return "[%s]:5555" % host
    return "%s:5555" % host


def _is_valid_serial(value):
    if type(value) is not str or not value or value == "-":
        return False
    if value[0] == "-" or _has_bad_unicode(value):
        return False
    for ch in value:
        if ch.isspace():
            return False
    return True


def _is_valid_adb_target(value):
    if type(value) is not str or not value or value == "-":
        return False
    if value[0] == "-" or _has_bad_unicode(value):
        return False
    if "_adb-tls-connect" in value:
        if value != value.strip(" "):
            return False
        for ch in value:
            if ch.isspace() and ch != " ":
                return False
        return True
    if _parse_endpoint(value) is not None:
        return True
    for ch in value:
        if ch.isspace():
            return False
    return True


def _strip_ansi(text):
    """Strip ECMA-48 ANSI escape sequences (7-bit/C1) and C0/DEL/C1 controls in O(N)."""
    if text.isascii() and _CONTROL_OR_ESC_RE.search(text) is None:
        return text
    out = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            j = i + 1
            if j >= n:
                break
            nxt = text[j]
            nxt_code = ord(nxt)
            if nxt == "[":
                j += 1
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                allow_bel = nxt == "]"
                j += 1
                while j < n:
                    c = text[j]
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    if c == "\x9c" or c == "\x18" or c == "\x1a" or (allow_bel and c == "\x07"):
                        j += 1
                        break
                    j += 1
                i = j
                continue
            if nxt in ("(", ")", "*", "+", "#"):
                if j + 1 < n and 0x30 <= ord(text[j + 1]) <= 0x7E:
                    i = j + 2
                else:
                    i = j
                continue
            if nxt == "%":
                if j + 1 < n and text[j + 1] in ("@", "G", "8"):
                    i = j + 2
                else:
                    i = j
                continue
            if 0x30 <= nxt_code <= 0x7E:
                i = j + 1
                continue
            # Keep literal characters after stray ESC (e.g. "\x1b/def" -> "/def").
            i = j
            continue
        if code == 0x9B:
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                i = j + 1
            else:
                i = j
            continue
        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            allow_bel = code == 0x9D
            j = i + 1
            while j < n:
                c = text[j]
                if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                if c == "\x9c" or c == "\x18" or c == "\x1a" or (allow_bel and c == "\x07"):
                    j += 1
                    break
                j += 1
            i = j
            continue
        if code == 0x0D:
            if i + 1 < n and text[i + 1] == "\n":
                i += 1
                continue
            i += 1
            continue
        if code == 0x0A or code == 0x09:
            out.append(ch)
            i += 1
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F:
            i += 1
            continue
        if code >= 0xA0 and unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _unquote_bounded(value, rounds=_MAX_UNQUOTE_ROUNDS):
    cur = value
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_param_key(key):
    if not key:
        return False
    if "%" not in key and key.isascii() and key.islower() and key.isalpha():
        return key in _SENSITIVE_PARAM_KEYS
    decoded = _unquote_bounded(key) if "%" in key else key
    norm = _NON_ALNUM_RE.sub("_", decoded.lower()).strip("_")
    if not norm:
        return False
    if norm in _SENSITIVE_PARAM_KEYS:
        return True
    for part in norm.split("_"):
        if part in _SENSITIVE_PARAM_PARTS:
            return True
    for substr in _SENSITIVE_PARAM_SUBSTRS:
        if substr in norm:
            return True
    return False


def _has_trigger(text):
    for tok in _TRIGGER_CHARS:
        if tok in text:
            return True
    return False


def _redact_pem_blocks(text):
    if _PEM_BEGIN not in text:
        return text
    out = []
    n = len(text)
    pos = 0
    next_end = -2
    while True:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        line_end = text.find("\n", start)
        hdr_limit = n if line_end == -1 else line_end
        hdr_close = text.find("-----", start + len(_PEM_BEGIN), hdr_limit)
        if hdr_close == -1:
            out.append(_REDACTED)
            pos = hdr_limit
            continue
        if next_end != -1 and next_end < hdr_close + 5:
            next_end = text.find(_PEM_END, hdr_close + 5)
        if next_end == -1:
            out.append(_REDACTED)
            pos = n
            break
        end_line_end = text.find("\n", next_end)
        end_limit = n if end_line_end == -1 else end_line_end
        end_close = text.find("-----", next_end + len(_PEM_END), end_limit)
        out.append(_REDACTED)
        pos = end_limit if end_close == -1 else end_close + 5
    return "".join(out)


def _redact_auth_headers(text):
    low = text.lower()
    if "authorization" not in low:
        return text
    out = []
    n = len(text)
    pos = 0
    while True:
        match = _AUTH_HDR_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.end()])
        key_end = match.group(1) or ""
        key_quoted = bool(key_end)
        key_escaped = key_end.startswith("\\")
        vstart = match.end()
        while vstart < n and text[vstart] in (" ", "\t"):
            out.append(text[vstart])
            vstart += 1
        if key_quoted and text.startswith(_REDACTED, vstart):
            k = vstart + len(_REDACTED)
            while k < n and text[k] in (" ", "\t"):
                k += 1
            if k == n or text[k] in ("\n", "}") or (text[k] == "," and _AUTH_CONT_RE.match(text, k + 1) is None):
                out.append(text[vstart:k])
                pos = k
                continue
        j = vstart
        quote = None
        esc_quote = False
        started_with_quote = False
        while j < n:
            ch = text[j]
            if ch == "\n":
                break
            if quote is not None:
                if esc_quote:
                    if ch == "\\":
                        k = j
                        while k < n and text[k] == "\\":
                            k += 1
                        bs = k - j
                        if k < n and text[k] == quote and bs % 2 == 1:
                            if bs % 4 == 1:
                                quote = None
                                esc_quote = False
                            j = k + 1
                            continue
                        j = k
                        continue
                    j += 1
                    continue
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == quote:
                    quote = None
                j += 1
                continue
            if key_escaped and ch == "\\" and j + 1 < n and text[j + 1] in ('"', "'"):
                if j == vstart or text[j - 1] in ("=", " ", "\t"):
                    quote = text[j + 1]
                    esc_quote = True
                    if j == vstart:
                        started_with_quote = True
                    j += 2
                    continue
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch in ('"', "'"):
                if j == vstart or text[j - 1] in ("=", " ", "\t"):
                    quote = ch
                    if j == vstart:
                        started_with_quote = True
                    j += 1
                    continue
                break
            if ch == "}" and key_quoted and started_with_quote:
                break
            if ch == "," and _AUTH_CONT_RE.match(text, j + 1) is None:
                break
            j += 1
        raw_val = text[vstart:j]
        if not raw_val:
            pos = j
            continue
        if raw_val.strip(" \t") == _REDACTED:
            out.append(raw_val)
        else:
            out.append(_REDACTED)
        pos = j
    return "".join(out)


def _scheme_start(text, sep_idx):
    floor = max(0, sep_idx - _MAX_SCHEME_LEN)
    idx = sep_idx
    while idx > floor and text[idx - 1] in _SCHEME_CHARS:
        idx -= 1
    if idx == sep_idx:
        return -1
    if idx > 0 and text[idx - 1] in _SCHEME_CHARS:
        return -1
    if text[idx] not in _ASCII_ALPHA:
        return -1
    return idx


def _find_qf_pos(text):
    q_idx = text.find("?")
    f_idx = text.find("#")
    if q_idx == -1:
        return len(text) if f_idx == -1 else f_idx
    if f_idx == -1:
        return q_idx
    return q_idx if q_idx < f_idx else f_idx


def _scrub_authority(body, is_schemed):
    if "@" not in body:
        if "%" in body:
            qf_pos = _find_qf_pos(body)
            prefix = body[:qf_pos]
            if "%" in prefix and (is_schemed or "=" not in prefix):
                decoded = _unquote_bounded(prefix)
                if decoded != prefix and "@" in decoded:
                    scrubbed = _scrub_authority(decoded, is_schemed)
                    if scrubbed != decoded:
                        return scrubbed + body[qf_pos:]
        return body

    qf_pos = _find_qf_pos(body)
    prefix = body[:qf_pos]
    if "@" not in prefix:
        return body

    search_end = qf_pos
    last_non_slash_at = -1
    while search_end > 0:
        cand = prefix.rfind("@", 0, search_end)
        if cand == -1:
            break
        if cand == 0:
            if is_schemed:
                last_non_slash_at = 0
            break
        if prefix[cand - 1] != "/":
            last_non_slash_at = cand
            break
        search_end = cand

    if last_non_slash_at != -1:
        if prefix[:last_non_slash_at] == _REDACTED:
            return body
        return _REDACTED + body[last_non_slash_at:]

    first_slash = prefix.find("/")
    if first_slash != -1:
        host_cand = prefix[:first_slash]
        if ":" in host_cand and _parse_endpoint(host_cand) is None:
            slash_at = prefix.find("/@", first_slash)
            if slash_at != -1:
                if prefix[: slash_at + 1] == _REDACTED:
                    return body
                return _REDACTED + body[slash_at + 1 :]
    return body


def _scrub_param_value(val, depth):
    if not val or val == _REDACTED:
        return val
    if depth >= _MAX_SCRUB_DEPTH:
        return val
    if "%" in val:
        decoded = _unquote_bounded(val)
        if decoded != val and _has_trigger(decoded):
            scrubbed = _redact_secrets_inner(decoded, depth + 1)
            if scrubbed != decoded:
                return scrubbed
    if "://" in val or "@" in val or "=" in val or ";" in val or "#" in val or "?" in val:
        scrubbed = _redact_secrets_inner(val, depth + 1)
        if scrubbed != val:
            return scrubbed
    return val


def _scrub_kv_segment(seg, depth):
    if "=" not in seg:
        if "%" in seg and depth < _MAX_SCRUB_DEPTH:
            decoded = _unquote_bounded(seg)
            if decoded != seg and _has_trigger(decoded):
                scrubbed = _redact_secrets_inner(decoded, depth + 1)
                if scrubbed != decoded:
                    return scrubbed
        return seg
    key, _eq, val = seg.partition("=")
    if _is_sensitive_param_key(key):
        if val == _REDACTED:
            return seg
        return "%s=%s" % (key, _REDACTED)
    scrubbed_val = _scrub_param_value(val, depth)
    if scrubbed_val != val:
        return "%s=%s" % (key, scrubbed_val)
    return seg


def _scrub_qf_string(qf_part, depth):
    if "=" not in qf_part and "%" not in qf_part and "@" not in qf_part and "://" not in qf_part:
        return qf_part
    parts = _QF_SPLIT_RE.split(qf_part)
    rebuilt = []
    for idx, part in enumerate(parts):
        if idx & 1 or not part:
            rebuilt.append(part)
        else:
            rebuilt.append(_scrub_kv_segment(part, depth))
    return "".join(rebuilt)


def _scrub_path_qf_matrix(text, is_bare, depth):
    qf_pos = _find_qf_pos(text)
    path_part = text[:qf_pos]
    qf_part = text[qf_pos:]

    if path_part:
        if ";" in path_part:
            segs = path_part.split(";")
            head = segs[0]
            if "%" in head and depth < _MAX_SCRUB_DEPTH:
                decoded = _unquote_bounded(head)
                if decoded != head and _has_trigger(decoded):
                    scrubbed = _redact_secrets_inner(decoded, depth + 1)
                    if scrubbed != decoded:
                        head = scrubbed
            rebuilt = [head]
            for seg in segs[1:]:
                rebuilt.append(_scrub_kv_segment(seg, depth))
            path_part = ";".join(rebuilt)
        elif is_bare and "=" in path_part:
            path_part = _scrub_qf_string(path_part, depth)
        elif "%" in path_part and depth < _MAX_SCRUB_DEPTH:
            decoded = _unquote_bounded(path_part)
            if decoded != path_part and _has_trigger(decoded):
                scrubbed = _redact_secrets_inner(decoded, depth + 1)
                if scrubbed != decoded:
                    path_part = scrubbed

    if qf_part:
        qf_part = _scrub_qf_string(qf_part, depth)
    return path_part + qf_part


def _scrub_bare_token(tok, depth):
    if "@" not in tok and "=" not in tok and ";" not in tok and "%" not in tok and "?" not in tok and "#" not in tok:
        return tok
    if "@" not in tok and "=" not in tok and ";" not in tok and "?" not in tok and "#" not in tok and "%" in tok:
        if depth >= _MAX_SCRUB_DEPTH:
            return tok
        decoded = _unquote_bounded(tok)
        if decoded != tok and _has_trigger(decoded):
            scrubbed = _redact_secrets_inner(decoded, depth + 1)
            if scrubbed != decoded:
                return scrubbed
        return tok
    result = _scrub_authority(tok, False)
    return _scrub_path_qf_matrix(result, True, depth)


def _scrub_bare_chunk(chunk, depth):
    if not chunk:
        return chunk
    if (
        "@" not in chunk
        and "=" not in chunk
        and ";" not in chunk
        and "%" not in chunk
        and "?" not in chunk
        and "#" not in chunk
    ):
        return chunk
    out = []
    n = len(chunk)
    pos = 0
    while pos < n:
        match = _BARE_STOP_RE.search(chunk, pos)
        if match is None:
            out.append(_scrub_bare_token(chunk[pos:], depth))
            break
        if match.start() > pos:
            out.append(_scrub_bare_token(chunk[pos : match.start()], depth))
        out.append(match.group(0))
        pos = match.end()
    return "".join(out)


def _redact_urls_and_tokens(text, depth):
    out = []
    n = len(text)
    pos = 0
    sep_cache = -2
    stop_cache = -2

    while pos < n:
        if sep_cache != -1 and sep_cache < pos:
            sep_cache = text.find("://", pos)
        if sep_cache == -1:
            out.append(_scrub_bare_chunk(text[pos:], depth))
            break
        s_start = _scheme_start(text, sep_cache)
        if s_start == -1:
            out.append(_scrub_bare_chunk(text[pos:sep_cache], depth))
            out.append("://")
            pos = sep_cache + 3
            continue
        if s_start > pos:
            out.append(_scrub_bare_chunk(text[pos:s_start], depth))

        body_start = sep_cache + 3
        if stop_cache != -1 and stop_cache < body_start:
            stop_match = _URL_STOP_RE.search(text, body_start)
            stop_cache = -1 if stop_match is None else stop_match.start()
        url_end = n if stop_cache == -1 else stop_cache

        scan_sep = text.find("://", body_start, url_end)
        sep_cache = -2
        while scan_sep != -1:
            next_start = _scheme_start(text, scan_sep)
            if next_start != -1 and next_start > body_start:
                split_at = next_start
                if split_at > body_start and text[split_at - 1] in (",", ";"):
                    split_at -= 1
                url_end = split_at
                sep_cache = scan_sep
                break
            scan_sep = text.find("://", scan_sep + 3, url_end)

        scheme = text[s_start:body_start]
        body = text[body_start:url_end]
        body = _scrub_authority(body, True)
        body = _scrub_path_qf_matrix(body, False, depth)
        out.append(scheme)
        out.append(body)
        pos = url_end
    return "".join(out)


def _redact_secrets_inner(text, depth):
    if depth >= _MAX_SCRUB_DEPTH or not text:
        return text
    text = _redact_pem_blocks(text)
    text = _redact_auth_headers(text)
    return _redact_urls_and_tokens(text, depth)


def _sanitize_diagnostic(text):
    """Strip ANSI/controls and redact secrets from diagnostic text (O(N), idempotent)."""
    if type(text) is not str:
        return ""
    if not text:
        return ""
    cleaned = _strip_ansi(text)
    redacted = _redact_secrets_inner(cleaned, 0)
    if "\n" in redacted or "\t" in redacted:
        redacted = redacted.replace("\n", " ").replace("\t", " ")
    return redacted


def normalize_adb_output(text):
    if type(text) is not str:
        return ""
    return text.replace("\r", "").strip()


def adb_devices_output(run_command, timeout=DEFAULT_FAST_TIMEOUT):
    """Return adb devices text; run_command is module.run_command or similar."""
    validated_timeout = _validate_timeout(timeout)
    if validated_timeout is None:
        return ""
    rc, out, _err = run_command_with_timeout(run_command, ["adb", "devices"], timeout=validated_timeout)
    if type(rc) is int and rc == 0 and type(out) is str:
        return out
    return ""


def adb_online(devices, target):
    if type(devices) is not str or not _is_valid_adb_target(target):
        return False
    pattern = re.compile(r"^%s[ \t]+device(?:[ \t]|$)" % re.escape(target))
    for line in normalize_adb_output(devices).split("\n"):
        if pattern.search(line) is not None:
            return True
    return False


def wireless_endpoints(row):
    """LAN before Tailscale — LAN is usually lower latency when both are up."""
    if type(row) is not tuple or len(row) != 3:
        return []
    _usb, ts_ip, lan = row
    endpoints = []
    if type(lan) is str and lan != "-" and _is_valid_host(lan):
        endpoints.append(_format_endpoint(lan))
    if type(ts_ip) is str and ts_ip != "-" and _is_valid_host(ts_ip):
        endpoints.append(_format_endpoint(ts_ip))
    return endpoints


def tcp_reachable(endpoint, timeout=CONNECT_PROBE_TIMEOUT):
    """Fast TCP probe of host:port so adb connect never blocks on a dead endpoint."""
    parsed = _parse_endpoint(endpoint)
    validated_timeout = _validate_timeout(timeout)
    if parsed is None or validated_timeout is None:
        return False
    host, port = parsed
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=float(validated_timeout))
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def connect_wireless(run_command, endpoint, *, require_probe=True, timeout=DEFAULT_FAST_TIMEOUT):
    """``adb connect`` to host:port. TCP probe is optional (mDNS wireless-debug
    often fails a plain socket probe but still accepts ``adb connect``).
    """
    if type(require_probe) is not bool:
        return False
    validated_timeout = _validate_timeout(timeout)
    if _parse_endpoint(endpoint) is None or validated_timeout is None:
        return False
    probe_timeout = min(float(validated_timeout), CONNECT_PROBE_TIMEOUT)
    if require_probe and not tcp_reachable(endpoint, timeout=probe_timeout):
        return False
    run_command_with_timeout(run_command, ["adb", "connect", endpoint], timeout=validated_timeout)
    return adb_online(adb_devices_output(run_command, timeout=validated_timeout), endpoint)


def adb_device_id(line):
    """Serial from an adb devices line (handles mDNS ids with spaces)."""
    if type(line) is not str or "\t" not in line:
        return None
    raw_target, _sep, raw_state = line.rpartition("\t")
    if raw_state.strip() != "device":
        return None
    candidate = raw_target.strip()
    if not _is_valid_adb_target(candidate):
        return None
    return candidate


def transport_rank(candidate):
    """Lower is better: USB < mDNS wireless-debug < ip:5555 (LAN/Tailscale)."""
    if type(candidate) is not str:
        return 2
    if ":" not in candidate:
        return 0
    if "_adb-tls-connect" in candidate:
        return 1
    return 2


def match_usb_serial(run_command, usb_serial, devices, timeout=DEFAULT_FAST_TIMEOUT):
    """Return connected adb target matching USB serial (direct or ro.serialno)."""
    validated_timeout = _validate_timeout(timeout)
    if not _is_valid_serial(usb_serial) or type(devices) is not str or validated_timeout is None:
        return None
    matches = []
    for line in normalize_adb_output(devices).split("\n"):
        candidate = adb_device_id(line)
        if not candidate:
            continue
        if candidate == usb_serial:
            matches.append(candidate)
            continue
        rc, out, _err = run_command_with_timeout(
            run_command,
            ["adb", "-s", candidate, "shell", "getprop", "ro.serialno"],
            timeout=validated_timeout,
        )
        if type(rc) is int and rc == 0 and normalize_adb_output(out) == usb_serial:
            matches.append(candidate)
    if not matches:
        return None
    return sorted(matches, key=transport_rank)[0]


def usb_serial_known(usb_serial):
    return _is_valid_serial(usb_serial)


def endpoint_serial(run_command, endpoint, timeout=DEFAULT_FAST_TIMEOUT):
    """``ro.serialno`` reported by the device behind an adb endpoint, or "" if unreadable."""
    validated_timeout = _validate_timeout(timeout)
    if not _is_valid_adb_target(endpoint) or validated_timeout is None:
        return ""
    rc, out, _err = run_command_with_timeout(
        run_command,
        ["adb", "-s", endpoint, "shell", "getprop", "ro.serialno"],
        timeout=validated_timeout,
    )
    return normalize_adb_output(out) if type(rc) is int and rc == 0 else ""


def _report_identity_mismatch(message):
    sys.stderr.write("adb_resolve: %s\n" % _sanitize_diagnostic(message))


def endpoint_identity_ok(run_command, endpoint, usb_serial, timeout=DEFAULT_FAST_TIMEOUT, report=None):
    """True when the device at ``endpoint`` is the one the inventory means.

    LAN addresses come from DHCP and drift: today's address for one phone may
    be another phone's tomorrow (hd8's stale .157 now belongs to m11), and
    ``adb connect`` happily attaches to whichever device answers. So every
    wireless endpoint is checked against the inventory USB serial
    (``ro.serialno``); a mismatch, or a serial that cannot be read, rejects
    the endpoint and is reported. With no known USB serial there is nothing to
    compare, so the endpoint is refused too: a wireless endpoint never skips
    the identity check (a devices.conf row needs its USB serial to be reached
    over Wi-Fi).
    """
    say = report or _report_identity_mismatch
    safe_endpoint = _sanitize_diagnostic(endpoint)
    safe_serial = _sanitize_diagnostic(usb_serial)
    if not usb_serial_known(usb_serial):
        say(
            _sanitize_diagnostic(
                "skipping %s: the inventory has no USB serial for this device, so a wireless endpoint cannot be "
                "identity-checked" % safe_endpoint
            )
        )
        return False
    if _parse_endpoint(endpoint) is None or _validate_timeout(timeout) is None:
        say(
            _sanitize_diagnostic("skipping %s: invalid wireless endpoint or timeout for identity check" % safe_endpoint)
        )
        return False
    found = endpoint_serial(run_command, endpoint, timeout=timeout)
    if found == usb_serial:
        return True
    if found:
        safe_found = _sanitize_diagnostic(found)
        say(
            _sanitize_diagnostic(
                "skipping %s: its ro.serialno is %r, the inventory expects %r"
                % (safe_endpoint, safe_found, safe_serial)
            )
        )
    else:
        say(
            _sanitize_diagnostic(
                "skipping %s: could not read ro.serialno to confirm it is %r" % (safe_endpoint, safe_serial)
            )
        )
    return False


def static_fallback(row, alias):
    """Best-guess target when nothing is in adb devices yet.

    Prefer the first TCP-open wireless endpoint; if none respond, return
    Tailscale over LAN (LAN IPs drift when the phone changes Wi-Fi).

    With a known USB serial the guess is Tailscale only (a Tailscale address
    belongs to one device for good), or the bare alias: a LAN address cannot be
    confirmed here and may now belong to another phone. Without a USB serial
    no wireless endpoint can be identity-checked, so the answer is the bare
    alias.
    """
    if type(row) is not tuple or len(row) != 3 or not usb_serial_known(row[0]):
        return alias
    _usb, ts_ip, _lan = row
    if type(ts_ip) is str and ts_ip != "-" and _is_valid_host(ts_ip):
        return _format_endpoint(ts_ip)
    return alias


def discover_mdns_endpoint(run_command, usb_serial, timeout=DEFAULT_FAST_TIMEOUT):
    """Wireless-debugging mDNS ``host:port`` for a USB serial (Fire / modern ADB).

    ``adb mdns services`` lines look like::

      adb-EXAMPLE-SERIAL-FIRE-Av5cQl_adb-tls-connect._tcp192.0.2.68:39081

    Classic ``ip:5555`` is often refused on Fire while this listener is up.
    """
    validated_timeout = _validate_timeout(timeout)
    if not _is_valid_serial(usb_serial) or validated_timeout is None:
        return None
    rc, out, _err = run_command_with_timeout(run_command, ["adb", "mdns", "services"], timeout=validated_timeout)
    if type(rc) is not int or rc != 0 or type(out) is not str:
        return None
    # The instance name is adb-<serial>-<random>: match the whole serial, not a prefix of another one.
    needle = "adb-%s-" % usb_serial
    for line in out.replace("\r", "").split("\n"):
        if needle not in line or "_adb-tls-connect" not in line:
            continue
        for match in _MDNS_IPV4_PORT_RE.finditer(line):
            candidate = match.group(1)
            if _parse_endpoint(candidate) is not None:
                return candidate
    return None


def resolve_adb(alias, run_command=None, conf_path=None):
    """USB when online, else mDNS wireless-debug, else LAN/TS :5555.

    When run_command is provided, tries adb connect for wireless targets and
    scans connected devices by ro.serialno when inventory IPs drift.
    """
    if not _is_valid_adb_target(alias):
        return ""
    row = device_row(alias, conf_path)
    if not row:
        return alias

    if not usb_serial_known(row[0]):
        # No serial, no identity check: no wireless endpoint is tried (not even adb connect).
        _report_identity_mismatch("%s has no USB serial in devices.conf; its wireless endpoints are not used" % alias)
        return alias

    if run_command is None:
        return static_fallback(row, alias)

    devices = adb_devices_output(run_command)
    usb, _ts_ip, _lan = row

    match = match_usb_serial(run_command, usb, devices)
    if match:
        return match

    # Prefer wireless-debugging mDNS (ephemeral port) before classic :5555 —
    # Fire HD often has adb_wifi_enabled without listening on 5555. Skip the
    # plain TCP probe — mDNS TLS endpoints often fail socket connect but work
    # with ``adb connect``.
    mdns = discover_mdns_endpoint(run_command, usb)
    if (
        mdns
        and (adb_online(devices, mdns) or connect_wireless(run_command, mdns, require_probe=False))
        and endpoint_identity_ok(run_command, mdns, usb)
    ):
        return mdns

    for endpoint in wireless_endpoints(row):
        if (adb_online(devices, endpoint) or connect_wireless(run_command, endpoint)) and endpoint_identity_ok(
            run_command, endpoint, usb
        ):
            return endpoint

    devices = adb_devices_output(run_command)
    match = match_usb_serial(run_command, usb, devices)
    if match:
        return match

    return static_fallback(row, alias)
