# -*- coding: utf-8 -*-
"""Command execution with systemic timeout support for stayturgid.android_common modules."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import math
import os
import re

# Default timeout durations in seconds
DEFAULT_FAST_TIMEOUT = 30  # Fast queries: adb devices, adb connect, adb shell getprop, pm list, settings
DEFAULT_SLOW_TIMEOUT = 180  # Slow transfers/installs: adb push, adb install, gh release download, apksigner sign
MAX_TIMEOUT_SECONDS = 86400 * 365
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_ERROR_BYTES = 65536
_MAX_RAW_CHARS = 65536
_TRUNCATION_SUFFIX = "...[truncated]"
_TRUNCATION_SUFFIX_BYTES = len(_TRUNCATION_SUFFIX.encode("utf-8"))
_REDACTED = "[REDACTED]"
_REDACTED_LOW = _REDACTED.lower()
_REDACTED_LEN = len(_REDACTED)

_CACHED_TIMEOUT_BIN = None

# Reject NUL, C0/C1 controls, line/paragraph separators, bidi/format chars, and lone surrogates.
_UNSAFE_ARG_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

# Sanitizer patterns: raw Unicode regexes, disjoint classes, strictly linear O(N).
_LINE_SEP_RE = re.compile(r"[\u2028\u2029]")
_OSC_DCS_RE = re.compile(r"(?:\x1b\]|\x9d|\x1b[P_^X]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c\n]*(?:\x07|\x1b\\|\x9c)?")
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ESC_RE = re.compile(r"\x1b(?:\$(?:[()*+\-./][0-~]|[@AB])|[()*+\-./][0-~]|%[@G]|[@-Z\\^_=>])")
_PRE_ANSI_INVIS_RE = re.compile(
    r"[\x00-\x06\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\u00ad\u034f\u061c\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ud800-\udfff]"
)
_CTRL_INVIS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ud800-\udfff]"
)
_WS_RE = re.compile(r"\s+")
_PEM_BEGIN_RE = re.compile(r"-{5}BEGIN (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY(?: BLOCK)?-{5}")
_PEM_END_RE = re.compile(r"-{5}END (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY(?: BLOCK)?-{5}")
_PPK_START_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(?:PuTTY-User-Key-File-\d+|Private-Lines)[ \t]*:")
_PPK_END_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])Private-(?:MAC|Hash)[ \t]*:[ \t]*[^\s,;)}]*")
_PPK_MAC_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(Private-(?:MAC|Hash)[ \t]*:[ \t]*)([^\s,;)}]+)")
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_-]{30,}|ya29\.[A-Za-z0-9._-]{16,}|GOCSPX-[A-Za-z0-9_-]{16,}"
    r"|A(?:K|S)IA[0-9A-Z]{16}(?![A-Za-z0-9])|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|(?:rk|pk|sk)_(?:live|test)_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{16,}(?![A-Za-z0-9_])"
    r"|pypi-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,}(?![A-Za-z0-9_]))"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{3,}={0,2}\.[A-Za-z0-9_-]{3,}={0,2}"
    r"(?:\.[A-Za-z0-9_-]+={0,2}){0,3}(?![A-Za-z0-9_-])"
)
_TELEGRAM_TOKEN_RE = re.compile(r"(?:(?<![A-Za-z0-9_])|(?<=/bot))\d{7,12}:AA[A-Za-z0-9_-]{28,}")
_SLACK_WEBHOOK_PATH_RE = re.compile(r"/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+(?:/[A-Za-z0-9_-]+)?")
_WEBHOOK_PATH_RE = re.compile(r"(?i)(/webhooks/|/hooks/catch/)(\d+/[A-Za-z0-9._-]+)")
_URL_SCHEME_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://")
_AUTH_STOP_RE = re.compile(r"[\s/?#\"'<>\]]")
_AUTH_SOFT_STOP_RE = re.compile(r"[,;)]")
_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])((?:Proxy-)?Authorization|(?:Set-)?Cookie|X-Api-Key|X-Auth-Token|"
    r"X-Access-Token|Private-Token|X-CSRF-Token|X-Session-Token|http\.extraheader)((?:\\?[\"'])?[ \t]*[:=][ \t]*)"
)
_AUTH_SCHEME_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(Bearer[ \t]+(?:token[ \t]+)?|Basic[ \t]+)([\"']?)")
_AUTH_PREFIX_RE = re.compile(r"(?i)(?:bearer[ \t]+(?:token[ \t]+)?|basic[ \t]+)")
_AUTH_VAL_SCAN_RE = re.compile(r"[\s\"',;)<>}\[\]{]")
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?i:token|api[-_]?key|password|secret|auth|(?:oauth2-)?bearer|header|user)|-u)"
    r"([ \t]+(?:=[ \t]*)?|=[ \t]*|(?<=-u)(?=[A-Za-z0-9_.+-]+:))"
)
_CLI_VAL_STOP_RE = re.compile(r"[\s,;)\]}\"']")
_CLI_VAL_SCAN_RE = re.compile(r"[\s,;)\]}\"'\[\{]")
_KV_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_.-]{0,63})(?:\\?[\"'])?[ \t]*[:=][ \t]*")
_KV_VAL_STOP_RE = re.compile(r"[\s,;}\])&#\"'\\]")
_KV_VAL_SCAN_RE = re.compile(r"[\s,;}\])&#\"'\\\[\{]")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_SPLIT_RE = re.compile(r"[_.\-]+")
_ENV_PLACEHOLDER_RE = re.compile(r"^(?:\$[A-Z_][A-Z0-9_]*|\$\{[A-Z0-9_.:-]+\}|<[A-Za-z_][A-Za-z0-9_.-]{0,39}>|\*+)$")

_PLACEHOLDER_WORDS = frozenset(
    "redacted none null nil empty unset missing expired invalid required true false ...".split()
)
_BASIC_PROSE_WORDS = frozenset(
    "auth authentication authorization usage info check setup config mode type scheme".split()
)
_SECRET_KEY_TOKENS = frozenset(
    "password passwd passphrase pass pwd secret token tokens bearer credential credentials authorization cookie cookies "
    "apikey apitoken authkey authtoken accesskey accesstoken refreshtoken privatekey signingkey clientsecret sessionid "
    "sessiontoken csrftoken xsrftoken".split()
)
_SECRET_KEY_FULL = frozenset(
    "aws_secret_access_key aws_session_token gh_token github_token gitlab_token slack_token discord_token "
    "x_amz_signature ovh_consumer ovh_application ovh_signature x_ovh_consumer x_ovh_application x_ovh_signature "
    "http_extraheader".split()
)
_SECRET_KEY_PAIRS = frozenset(
    tuple(pair.split(":"))
    for pair in (
        "api:key auth:key access:key private:key signing:key secret:key encryption:key "
        "consumer:key application:key app:key client:secret session:id"
    ).split()
)
_NON_SECRET_KEYS = frozenset(
    "max_tokens prompt_tokens completion_tokens input_tokens output_tokens total_tokens "
    "token_count token_limit token_ttl token_expiry token_type ovh_app_id".split()
)
_TRAIL_PUNCT = ".,;?!"


def _to_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value).decode("utf-8", errors="replace")
        text = str(value)
        return text if isinstance(text, str) else "<unprintable>"
    except Exception:
        return "<unprintable>"


def _strip_trail_punct(value):
    end = len(value)
    while end > 0 and value[end - 1] in _TRAIL_PUNCT:
        end -= 1
    opens, closes = value.count("[", 0, end), value.count("]", 0, end)
    while end > 0 and value[end - 1] == "]" and opens < closes:
        end -= 1
        closes -= 1
    return (value, "") if end == 0 else (value[:end], value[end:])


def _strip_partial_redacted(text):
    last_open = text.rfind("[")
    if last_open != -1 and "]" not in text[last_open:] and _REDACTED.startswith(text[last_open:]):
        return text[:last_open]
    return text


def _is_placeholder(value):
    s = value.strip()
    return not s or s == _REDACTED or s.lower() in _PLACEHOLDER_WORDS or _ENV_PLACEHOLDER_RE.match(s) is not None


def _is_secret_key(key):
    parts = [p for p in _KEY_SPLIT_RE.split(_CAMEL_RE.sub(r"\1_\2", key).lower()) if p]
    if not parts:
        return False
    joined = "_".join(parts)
    if joined in _NON_SECRET_KEYS:
        return False
    return (
        joined in _SECRET_KEY_FULL
        or any(p in _SECRET_KEY_TOKENS for p in parts)
        or any(pair in _SECRET_KEY_PAIRS for pair in zip(parts, parts[1:]))
    )


def _is_valid_bin_path(path):
    if not isinstance(path, str) or not path or not path.strip():
        return False
    if path.startswith("-") or not os.path.isabs(path):
        return False
    return _UNSAFE_ARG_RE.search(path) is None


def _validate_timeout(timeout):
    if isinstance(timeout, bool):
        raise ValueError("timeout must be a positive finite number, not bool")
    if not isinstance(timeout, (int, float)):
        raise TypeError("timeout must be an int or float, got %s" % type(timeout).__name__)
    if (isinstance(timeout, float) and not math.isfinite(timeout)) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number, got %r" % (timeout,))
    if timeout > MAX_TIMEOUT_SECONDS:
        raise ValueError("timeout exceeds maximum of %ds: %r" % (MAX_TIMEOUT_SECONDS, timeout))
    return int(math.ceil(timeout))


def _validate_max_stdout_bytes(max_stdout_bytes):
    if max_stdout_bytes is None:
        return None
    if isinstance(max_stdout_bytes, bool):
        raise ValueError("max_stdout_bytes must be a positive int or None, not bool")
    if not isinstance(max_stdout_bytes, int):
        raise TypeError("max_stdout_bytes must be an int or None, got %s" % type(max_stdout_bytes).__name__)
    if max_stdout_bytes <= 0:
        raise ValueError("max_stdout_bytes must be a positive int, got %r" % (max_stdout_bytes,))
    return max_stdout_bytes


def _validate_cmd(cmd):
    if isinstance(cmd, (str, bytes, bytearray)):
        raise TypeError("cmd must be a sequence of strings, not %s" % type(cmd).__name__)
    if not isinstance(cmd, (list, tuple)):
        try:
            items = list(cmd)
        except TypeError:
            raise TypeError("cmd must be a sequence of strings, got %s" % type(cmd).__name__)
    else:
        items = list(cmd)

    if not items:
        raise ValueError("cmd must be a non-empty sequence of strings")

    for idx, arg in enumerate(items):
        if not isinstance(arg, str):
            raise TypeError("cmd[%d] must be a str, got %s" % (idx, type(arg).__name__))
        if _UNSAFE_ARG_RE.search(arg) is not None:
            raise ValueError("cmd[%d] contains forbidden control, bidi, or surrogate characters" % idx)
        if idx == 0:
            if not arg or not arg.strip():
                raise ValueError("cmd[0] must be a non-empty executable name or path")
            if arg.startswith("-"):
                raise ValueError("cmd[0] must not start with '-'")
    return items


def _validate_what(what):
    if not isinstance(what, str) or not what.strip():
        raise ValueError("what must be a non-empty string")
    if _UNSAFE_ARG_RE.search(what) is not None:
        raise ValueError("what contains forbidden control, bidi, or surrogate characters")
    return what


def _truncate_utf8(text, max_bytes, suffix=_TRUNCATION_SUFFIX):
    if max_bytes <= 0:
        return ""
    clean = _SURROGATE_RE.sub("", _to_text(text))
    raw = clean.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return clean

    suffix_bytes = suffix.encode("utf-8", errors="replace")
    if len(suffix_bytes) >= max_bytes:
        cut = max_bytes
        while cut > 0 and (raw[cut] & 0xC0) == 0x80:
            cut -= 1
        return raw[:cut].decode("utf-8", errors="replace")

    budget = max_bytes - len(suffix_bytes)
    cut = budget
    while cut > 0 and (raw[cut] & 0xC0) == 0x80:
        cut -= 1

    # Never split a [REDACTED] token across a truncation boundary.
    return _strip_partial_redacted(raw[:cut].decode("utf-8", errors="replace")) + suffix


def _redact_pem_and_ppk(text):
    low = text.lower()
    if "-----" in text or "putty-user-key-file-" in low or "private-lines" in low:
        out, in_pem, in_ppk = [], False, False
        for line in text.splitlines(keepends=True):
            body, nl = line.rstrip("\n"), ("\n" if line.endswith("\n") else "")
            if in_pem:
                end_m = _PEM_END_RE.search(body)
                if end_m is None:
                    continue
                in_pem, body = False, body[end_m.end() :]
                if not body:
                    out.append(nl)
                    continue
            if in_ppk:
                end_m = _PPK_END_RE.search(body)
                if end_m is not None:
                    in_ppk, body = False, body[end_m.end() :]
                    if not body:
                        out.append(nl)
                        continue
                elif not body.strip():
                    in_ppk = False
                    out.append(line)
                    continue
                else:
                    continue
            start_m = _PEM_BEGIN_RE.search(body)
            if start_m is not None:
                parts, pos = [], 0
                while start_m is not None:
                    parts.extend((body[pos : start_m.start()], _REDACTED))
                    end_m = _PEM_END_RE.search(body, start_m.end())
                    if end_m is None:
                        in_pem, pos = True, len(body)
                        break
                    pos = end_m.end()
                    start_m = _PEM_BEGIN_RE.search(body, pos)
                body = "".join(parts) + body[pos:]
                if in_pem:
                    out.append(body + nl)
                    continue
            ppk_m = _PPK_START_RE.search(body)
            if ppk_m is not None:
                parts, pos = [], 0
                while ppk_m is not None:
                    parts.extend((body[pos : ppk_m.start()], _REDACTED))
                    end_m = _PPK_END_RE.search(body, ppk_m.end())
                    if end_m is None:
                        in_ppk, pos = True, len(body)
                        break
                    pos = end_m.end()
                    ppk_m = _PPK_START_RE.search(body, pos)
                out.append("".join(parts) + body[pos:] + nl)
            else:
                out.append(body + nl)
        text = "".join(out)
        low = text.lower()
    if "private-mac" in low or "private-hash" in low:

        def _mac_sub(m):
            core, trail = _strip_trail_punct(m.group(2))
            return m.group(0) if _is_placeholder(core) else m.group(1) + _REDACTED + trail

        return _PPK_MAC_RE.sub(_mac_sub, text)
    return text


def _find_auth_end(text, start):
    scheme_m = _URL_SCHEME_RE.search(text, start)
    limit = len(text) if scheme_m is None else scheme_m.start()
    pos = start
    while True:
        stop_m = _AUTH_STOP_RE.search(text, pos, limit)
        end = limit if stop_m is None else stop_m.start()
        if (
            stop_m is not None
            and text[end] == "]"
            and end - start >= _REDACTED_LEN - 1
            and text[end - _REDACTED_LEN + 1 : end + 1].lower() == _REDACTED_LOW
        ):
            pos = end + 1
            continue
        soft_m = _AUTH_SOFT_STOP_RE.search(text, start, end)
        if soft_m is not None and ":" not in text[start : soft_m.start()]:
            return soft_m.start()
        return end


def _redact_url_userinfo(text):
    if "://" not in text or "@" not in text:
        return text
    out, cursor, skip_until = [], 0, 0
    for match in _URL_SCHEME_RE.finditer(text):
        start = match.end()
        if start < skip_until:
            continue
        end = _find_auth_end(text, start)
        at_pos = text.rfind("@", start, end)
        if at_pos == -1:
            skip_until = end
            continue
        if text[start:at_pos] != _REDACTED:
            out.extend((text[cursor:start], _REDACTED))
            cursor = at_pos
        skip_until = at_pos
    return text if not out else "".join(out) + text[cursor:]


def _find_closing_quote(text, start, quote):
    idx, limit = start, text.find("\n", start)
    limit = len(text) if limit == -1 else limit
    qlen = len(quote)
    while idx < limit:
        pos = text.find(quote, idx, limit)
        if pos == -1:
            return -1
        bs, k = 0, pos - 1
        while k >= start and text[k] == "\\":
            bs += 1
            k -= 1
        if (qlen == 1 and bs % 2 == 1) or (qlen == 2 and bs % 4 != 0):
            idx = pos + qlen
            continue
        return pos
    return -1


def _strip_auth_prefix(value):
    low = value.lower()
    for prefix in ("bearer ", "basic "):
        if low.startswith(prefix):
            return value[len(prefix) :].strip()
    return value


def _find_value_end(text, start, scan_re):
    pos, sq_depth, brace_depth = start, 0, 0
    while True:
        stop_m = scan_re.search(text, pos)
        if stop_m is None:
            return len(text)
        idx, ch = stop_m.start(), stop_m.group(0)
        if ch == "[":
            sq_depth += 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "]" and sq_depth > 0:
            sq_depth -= 1
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
        elif ch == "," and sq_depth > 0:
            pass
        else:
            return idx
        pos = idx + 1


def _redact_delimited(text, pattern, stop_re, is_secret_match, is_header=False, scan_re=None):
    out, cursor, skip_until, n = [], 0, 0, len(text)
    for match in pattern.finditer(text):
        if match.start() < skip_until or match.end() >= n or not is_secret_match(match):
            continue
        val_start = match.end()
        quote = text[val_start : val_start + 2]
        if quote not in ('\\"', "\\'"):
            quote = text[val_start] if text[val_start] in ('"', "'") else ""
        if quote:
            inner_start = val_start + len(quote)
            close_pos = _find_closing_quote(text, inner_start, quote)
            if close_pos != -1:
                inner = text[inner_start:close_pos]
                stripped = _strip_auth_prefix(inner)
                keep = (
                    _is_placeholder(stripped)
                    if is_header
                    else (
                        _is_placeholder(inner)
                        or (
                            stripped != inner
                            and bool(stripped)
                            and stripped.lower() != _REDACTED_LOW
                            and _is_placeholder(stripped)
                        )
                    )
                )
                if not keep:
                    out.extend((text[cursor:inner_start], _REDACTED))
                    cursor = close_pos
                skip_until = close_pos + len(quote)
            else:
                line_end = text.find("\n", inner_start)
                val_end = n if line_end == -1 else line_end
                out.extend((text[cursor:inner_start], _REDACTED, quote))
                cursor = skip_until = val_end
            continue
        if is_header:
            sep = match.group(2) if (match.lastindex and match.lastindex >= 2) else ""
            line_end = text.find("\n", val_start)
            val_end = n if line_end == -1 else line_end
            for marker in ("\\r\\n", "\\n"):
                pos = text.find(marker, val_start, val_end)
                val_end = pos if pos != -1 else val_end
            if "=" in sep:
                pos = text.find("&", val_start, val_end)
                val_end = pos if pos != -1 else val_end
            prev_q = text[match.start() - 2 : match.start()] if match.start() >= 2 else ""
            if prev_q not in ('\\"', "\\'"):
                prev_q = text[match.start() - 1] if match.start() > 0 else ""
            if prev_q in ('"', "'", '\\"', "\\'") and not sep.startswith(prev_q):
                pos = text.find(prev_q, val_start, val_end)
                val_end = pos if pos != -1 else val_end
            core, _trail = _strip_trail_punct(text[val_start:val_end].rstrip(" \t"))
            if not _is_placeholder(_strip_auth_prefix(core)):
                out.extend((text[cursor:val_start], _REDACTED))
                cursor = val_start + len(core)
            skip_until = val_end
            continue
        auth_m = _AUTH_PREFIX_RE.match(text, val_start)
        if auth_m is not None:
            after_auth = auth_m.end()
            if text[after_auth : after_auth + _REDACTED_LEN].lower() == _REDACTED_LOW:
                red_end = after_auth + _REDACTED_LEN
                if red_end == n or stop_re.match(text, red_end) is not None:
                    out.extend((text[cursor:val_start], _REDACTED))
                    cursor = skip_until = red_end
                    continue
            tok_end = _find_value_end(text, after_auth, scan_re or stop_re)
            tok_core, _tok_trail = _strip_trail_punct(text[after_auth:tok_end])
            if tok_core and _is_placeholder(tok_core):
                skip_until = tok_end
                continue
        search_from = val_start
        if text[val_start : val_start + _REDACTED_LEN].lower() == _REDACTED_LOW:
            red_end = val_start + _REDACTED_LEN
            if red_end == n or stop_re.match(text, red_end) is not None:
                if text[val_start:red_end] != _REDACTED:
                    out.extend((text[cursor:val_start], _REDACTED))
                    cursor = red_end
                skip_until = red_end
                continue
            search_from = red_end
        if text.startswith("${", val_start):
            brace_end = text.find("}", val_start, val_start + 128)
            if brace_end != -1 and _ENV_PLACEHOLDER_RE.match(text[val_start : brace_end + 1]) is not None:
                after_brace = brace_end + 1
                if after_brace == n or stop_re.match(text, after_brace) is not None:
                    skip_until = after_brace
                    continue
        val_end = _find_value_end(text, search_from, scan_re or stop_re)
        core, _trail = _strip_trail_punct(text[val_start:val_end])
        if core and not (pattern is _CLI_FLAG_RE and match.group(1).lower() in ("-u", "--user") and ":" not in core):
            if not _is_placeholder(core):
                out.extend((text[cursor:val_start], _REDACTED))
                cursor = val_start + len(core)
        skip_until = val_end
    return text if not out else "".join(out) + text[cursor:]


def _redact_auth_schemes(text):
    out, cursor, skip_until, n = [], 0, 0, len(text)
    for match in _AUTH_SCHEME_RE.finditer(text):
        if match.start() < skip_until or match.end() >= n:
            continue
        val_start, quote = match.end(), match.group(2)
        if not quote:
            esc_q = text[val_start : val_start + 2]
            if esc_q in ('\\"', "\\'"):
                quote = esc_q
                val_start += 2
                if val_start >= n:
                    continue
        if quote:
            close_pos = _find_closing_quote(text, val_start, quote)
            if close_pos != -1:
                inner = text[val_start:close_pos]
                if not _is_placeholder(inner):
                    out.extend((text[cursor:val_start], _REDACTED))
                    cursor = close_pos
                skip_until = close_pos + len(quote)
            else:
                line_end = text.find("\n", val_start)
                val_end = n if line_end == -1 else line_end
                out.extend((text[cursor:val_start], _REDACTED, quote))
                cursor = skip_until = val_end
            continue
        val_end = _find_value_end(text, val_start, _AUTH_VAL_SCAN_RE)
        core, _trail = _strip_trail_punct(text[val_start:val_end])
        prefix_low = match.group(1).lower()
        if (
            not core
            or _is_placeholder(core)
            or (prefix_low.startswith("basic") and core.lower() in _BASIC_PROSE_WORDS)
            or (prefix_low.startswith("bearer") and core.lower() == "token")
        ):
            skip_until = val_end
            continue
        out.extend((text[cursor:val_start], _REDACTED))
        cursor = skip_until = val_start + len(core)
    return text if not out else "".join(out) + text[cursor:]


def _sanitize_diagnostic(text):
    """Sanitize untrusted stderr/error text in linear O(N) time and idempotently."""
    try:
        if isinstance(text, (bytes, bytearray, memoryview)):
            clean = bytes(text[: _MAX_RAW_CHARS * 4]).decode("utf-8", errors="replace")
        else:
            clean = _to_text(text)
    except Exception:
        return "<unprintable>"
    if not clean:
        return ""
    was_capped = len(clean) > _MAX_RAW_CHARS
    if was_capped:
        clean = clean[:_MAX_RAW_CHARS]
    clean = _LINE_SEP_RE.sub("\n", clean.replace("\r\n", "\n").replace("\r", "\n"))
    if "\x1b" in clean or not clean.isascii():
        clean = _PRE_ANSI_INVIS_RE.sub("", clean)
        clean = _ESC_RE.sub("", _CSI_RE.sub("", _OSC_DCS_RE.sub("", clean)))
    clean = _CTRL_INVIS_RE.sub("", clean)
    clean = _redact_pem_and_ppk(clean)
    clean = _TOKEN_RE.sub(lambda m: _REDACTED + ("." if m.group(0).endswith(".") else ""), clean)
    clean = _TELEGRAM_TOKEN_RE.sub(_REDACTED, _JWT_RE.sub(_REDACTED, clean))
    clean = _SLACK_WEBHOOK_PATH_RE.sub("/services/[REDACTED]", clean)
    clean = _WEBHOOK_PATH_RE.sub(lambda m: m.group(1) + _REDACTED + ("." if m.group(2).endswith(".") else ""), clean)
    clean = _redact_url_userinfo(clean)
    clean = _redact_delimited(clean, _HEADER_RE, _KV_VAL_STOP_RE, lambda _m: True, is_header=True)
    clean = _redact_auth_schemes(clean)
    clean = _redact_delimited(clean, _CLI_FLAG_RE, _CLI_VAL_STOP_RE, lambda _m: True, scan_re=_CLI_VAL_SCAN_RE)
    clean = _redact_delimited(
        clean, _KV_KEY_RE, _KV_VAL_STOP_RE, lambda m: _is_secret_key(m.group(1)), scan_re=_KV_VAL_SCAN_RE
    )
    clean = _WS_RE.sub(" ", clean).strip()
    if was_capped:
        budget = max(0, MAX_ERROR_BYTES - _TRUNCATION_SUFFIX_BYTES)
        return _strip_partial_redacted(_truncate_utf8(clean, budget, suffix="")) + _TRUNCATION_SUFFIX
    return _truncate_utf8(clean, MAX_ERROR_BYTES)


def resolve_timeout_bin(get_bin_path_fn=None):
    """Find local coreutils `timeout` binary path or return None if missing.

    A caller-provided ``get_bin_path_fn`` (e.g. ``module.get_bin_path``) is
    authoritative and consulted fresh on every call — it is never cached,
    since different callers (or the same call site under test) may resolve
    it differently. Only the hardcoded-path filesystem scan used when no
    ``get_bin_path_fn`` is available gets memoized process-wide, since that
    represents a real, call-independent system fact worth avoiding repeated
    stat() calls for.
    """
    global _CACHED_TIMEOUT_BIN

    if get_bin_path_fn is not None:
        if not callable(get_bin_path_fn):
            raise TypeError("get_bin_path_fn must be callable or None")
        try:
            bin_path = get_bin_path_fn("timeout")
        except Exception:
            bin_path = None
        if bin_path and _is_valid_bin_path(bin_path):
            return bin_path

    if _CACHED_TIMEOUT_BIN is not None:
        if _is_valid_bin_path(_CACHED_TIMEOUT_BIN):
            return _CACHED_TIMEOUT_BIN
        _CACHED_TIMEOUT_BIN = None

    bin_path = None
    for candidate in ("/opt/homebrew/bin/timeout", "/usr/bin/timeout", "/bin/timeout"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            bin_path = candidate
            break

    if bin_path:
        _CACHED_TIMEOUT_BIN = bin_path
    return bin_path


def run_command_with_timeout(
    run_command_fn,
    cmd,
    timeout=DEFAULT_FAST_TIMEOUT,
    get_bin_path_fn=None,
    what="ADB command",
    max_stdout_bytes: int | None = None,
):
    """Execute cmd via run_command_fn, prefixing with `timeout <seconds>` if available.

    Handles returncode 124 (coreutils timeout command timeout) by returning
    rc=124 and appending an explicit error message to stderr. ``what`` is the
    noun in that sentence so a download is not reported as an ADB failure.

    ``max_stdout_bytes`` defaults to ``None``, preserving complete stdout for
    structured-data callers (such as JSON parsing). Pass a positive ``int``
    (for example ``MAX_OUTPUT_BYTES``) to truncate stdout cleanly on a UTF-8
    boundary with a trailing marker. Stderr is always sanitized and bounded to
    ``MAX_ERROR_BYTES``.
    """
    if not callable(run_command_fn):
        raise TypeError("run_command_fn must be callable")
    validated_cmd = _validate_cmd(cmd)
    exec_cmd = list(validated_cmd)
    timeout_secs = _validate_timeout(timeout)
    clean_what = _validate_what(what)
    stdout_limit = _validate_max_stdout_bytes(max_stdout_bytes)
    timeout_bin = resolve_timeout_bin(get_bin_path_fn=get_bin_path_fn)

    if timeout_bin and exec_cmd[0] != timeout_bin:
        exec_cmd = [timeout_bin, str(timeout_secs)] + exec_cmd

    rc, out, err = run_command_fn(exec_cmd)
    if isinstance(rc, bool) or not isinstance(rc, int):
        raise ValueError("run_command_fn returned non-integer rc: %r" % (rc,))

    if stdout_limit is None:
        safe_out = _SURROGATE_RE.sub("", _to_text(out))
    else:
        safe_out = _truncate_utf8(out, stdout_limit)
    safe_err = _sanitize_diagnostic(err)

    if rc == 124:
        timeout_msg = _sanitize_diagnostic(
            "%s timed out after %ds: %s" % (clean_what, timeout_secs, " ".join(validated_cmd))
        )
        timeout_msg = _truncate_utf8(timeout_msg, MAX_ERROR_BYTES)
        reserve = len(timeout_msg.encode("utf-8", errors="replace")) + (1 if safe_err else 0)
        if safe_err:
            avail = max(0, MAX_ERROR_BYTES - reserve)
            safe_err = _truncate_utf8(safe_err, avail)
        safe_err = (safe_err + "\n" if safe_err else "") + timeout_msg
    else:
        safe_err = _truncate_utf8(safe_err, MAX_ERROR_BYTES)

    return rc, safe_out, safe_err
