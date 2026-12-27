"""Shared compact diagnostic redactor and terminal/secret sanitizer for stayturgid collections.

Canonical collection module_util in ``stayturgid.android_common`` (reused by
``stayturgid.termux``, ``stayturgid.play``, and ``stayturgid.fleet`` via their
declared ``stayturgid.android_common`` dependency, following ``plain_run.py``).

Applies strictly linear O(N) stdlib-only passes:
1. Safe coercion (bytes/bytearray/memoryview/hostile __str__) and raw cap.
2. ANSI/OSC/DCS/ESC/C1 stripping and Unicode/control normalization.
3. PEM/SSH/PPK private key redaction (preserving public keys).
4. High-signal token prefixes and webhook secret path segments.
5. URL userinfo redaction (preserving emails and credential-free URLs).
6. Sensitive headers, CLI auth flags (including bundled curl ``-sH``/``-su``),
   KV/JSON secret assignments, and standalone Bearer/Basic (preserving
   placeholders for idempotency).
7. Optional single-line collapse and UTF-8 / ``[REDACTED]``-safe truncation.
"""

from __future__ import annotations

import base64
import re

DEFAULT_MAX_LEN = 512
REDACTED = "[REDACTED]"
_MAX_RAW_CHARS = 65_536
_ELLIPSIS = "..."
_MAX_HEADER_NAME_LEN = 128

__all__ = ["DEFAULT_MAX_LEN", "REDACTED", "sanitize_diagnostic"]

# Raw regexes only; non-ASCII Unicode code-point scrubbing uses str.translate.
# Keep OSC/DCS before CSI (so unterminated OSC stops before \x1b[) and 2-byte ESC last (for \x1b\\).
_ANSI_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\x1b\][^\x07\x1b\r\n]*(?:\x07|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x1b[PX^_][^\x1b\r\n]*(?:\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x9d[^\x07\x9c\x1b\r\n]*(?:\x9c|\x07|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"[\x90\x98\x9e\x9f][^\x9c\x1b\r\n]*(?:\x9c|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]"),
    re.compile(r"\x9b[0-?]*[ -/]*[@-~]"),
    re.compile(r"\x1b\$[()*+][ -~]"),
    re.compile(r"\x1b\$[@AB]"),
    re.compile(r"\x1b[()*+\-./][ -~]"),
    re.compile(r"\x1b[@-Z\\-_]"),
)
_C1_ANSI_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
_PRE_ANSI_TRANSLATE: dict[int, str | None] = {
    **{cp: "\n" for cp in (0x0D, 0x2028, 0x2029)},
    **dict.fromkeys((*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F, 0x061C)),
    **dict.fromkeys((*range(0x200B, 0x200E), 0x2060, 0xFEFF, 0x00AD, 0x034F, 0x180E)),
    **dict.fromkeys(range(0xD800, 0xE000)),
}
_CONTROL_TRANSLATE: dict[int, str | None] = dict.fromkeys(
    (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F, *range(0x80, 0xA0))
)
# (literal substring guard, compiled regex, replacement)
_TOKEN_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("sk-", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin|ant|or-v1|live|test)-[A-Za-z0-9_-]{12,}"), REDACTED),
    ("sk-", re.compile(r"(?<![A-Za-z0-9])sk-(?!redacted\b)[A-Za-z0-9_-]{20,}"), REDACTED),
    ("gh", re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{20,}"), REDACTED),
    ("github_pat_", re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}"), REDACTED),
    ("AIza", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"), REDACTED),
    ("ya29.", re.compile(r"(?<![A-Za-z0-9])ya29\.[0-9A-Za-z._-]{20,}"), REDACTED),
    ("GOCSPX-", re.compile(r"(?<![A-Za-z0-9])GOCSPX-[0-9A-Za-z_-]{20,}"), REDACTED),
    ("IA", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}"), REDACTED),
    ("xox", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[0-9A-Za-z-]{10,}"), REDACTED),
    ("_", re.compile(r"(?<![A-Za-z0-9])(?:rk|pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"), REDACTED),
    ("npm_", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,}"), REDACTED),
    ("pypi-", re.compile(r"(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{20,}"), REDACTED),
    ("hf_", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}"), REDACTED),
    (":AA", re.compile(r"(?<![0-9])[0-9]{8,11}:AA[A-Za-z0-9_-]{30,}"), REDACTED),
    ("/services/T", re.compile(r"/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"), f"/services/{REDACTED}"),
    ("/webhooks/", re.compile(r"(/(?:api/(?:v[0-9]+/)?)?webhooks/)[0-9]+/[A-Za-z0-9._-]+"), rf"\1{REDACTED}"),
    ("/hooks/catch/", re.compile(r"/hooks/catch/[0-9]+/[A-Za-z0-9._-]+"), f"/hooks/catch/{REDACTED}"),
)
_JWT_SEG1_RE = re.compile(r"(?<![A-Za-z0-9])eyJ")
_B64U_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_RAW_TAIL_LOOKAHEAD = 4_096
_TRUNCATED_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-(?!redacted\b)|gh[pousr]_|github_pat_|AIza|ya29\.|GOCSPX-|AKIA|ASIA|xox[baprs]-|(?:rk|pk|sk)_(?:live|test)_|eyJ|npm_|pypi-|hf_)"
    r"|(?<![0-9])[0-9]{8,11}:AA"
    r"|/services/T|/webhooks/|/hooks/catch/"
)
_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}:(?://|\\\/\\\/|\\\\\/\\\\\/)")
_URL_AUTH_HARD_STOP = frozenset(" \t\r\n/?#\"'<>")
_URL_AUTH_SOFT_STOP = frozenset(",;)")
_PLACEHOLDERS = frozenset({"", "[redacted]", "[redacted]...", "<redacted>", "***", "none", "null", "true", "false"})
_ENV_PLACEHOLDER_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_.-]*\}")
_AUTH_SCHEMES = frozenset(
    "bearer basic token digest oauth apikey bot negotiate ntlm mac hoba mutual vapid "
    "aws4-hmac-sha256 scram-sha-256 scram-sha-1".split()
)
_MULTI_TOKEN_AUTH_SCHEMES = frozenset({"digest", "oauth", "aws4-hmac-sha256"})
_MULTI_TOKEN_AUTH_STOP = frozenset("\n&")
_HEADER_NAMES = frozenset(
    "proxy-authorization authorization set-cookie cookie x-api-key x-auth-token "
    "x-access-token private-token x-csrf-token x-session-token http.extraheader".split()
)
_HEADER_RE = re.compile(
    r"""(?i)(?P<name>proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token|x-access-token|private-token|x-csrf-token|x-session-token|http\.extraheader)(?P<trail>\\"|["']?)(?P<sep>[ \t]*[:=][ \t]*)"""
)
_CLI_FLAG_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_-])(?:"""
    r"""(?P<flag>--oauth2-bearer|--token|--api-key|--api_key|--password|--secret|--auth|--bearer|--header|--user)"""
    r"""(?P<sep>\\",[ \t]*|["'],[ \t]*|[ \t]*=[ \t]*|[ \t]+)"""
    r"""|(?P<sflag>(?-i:-[fsSLkiIvNgqnGOJ460]{0,8}[uUH]))"""
    r"""(?P<ssep>\\",[ \t]*|["'],[ \t]*|[ \t]*=[ \t]*|[ \t]+|(?=[^\s=]))"""
    r""")"""
)
_BEARER_PREFIX_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(?P<prefix>Bearer(?:[ \t]+token)?)[ \t]+")
_BASIC_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(Basic)[ \t]+([A-Za-z0-9+/=_-]{4,})")
_KV_SECRET_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9])(?P<key>client_secret|clientsecret|private_key|privatekey|auth_token|authtoken|refresh_token|refreshtoken|session_id|session_token|sessiontoken|signing_key|signingkey|webhook_secret|webhooksecret|webhook_url|access_key|accesskey|secret_key|consumer_key|consumerkey|dbpassword|api_key|api-key|x-api-key|ovh_app_key|ovh_consumer|ovh_application|ovh_signature|passphrase|password|passwd|pwd|secret|token|apikey|cookie|credentials|credential|bearer)(?P<trail>\\"|["']?)(?P<sep>[ \t]*[:=][ \t]*)"""
)
_WS_RE = re.compile(r"[ \t\r\n]+")
_UNQUOTED_STOP = frozenset(" \t\n&;,}])\"'")
_BEARER_STOP = _UNQUOTED_STOP | {"\\"}
_CLI_STOP = frozenset(" \t\n;)\"'")
_CLI_SHELL_DELIM = frozenset(" \t\n;)")
_NL_STOP = frozenset("\n")
_PPK_WS_STOP = frozenset(" \t\r\n\"',;}]")
_PPK_TRAILERS = ("Private-MAC:", "Private-Hash:")
_PPK_MARKERS = ("Private-Lines:", "Private-MAC:", "Private-Hash:")
_PPK_LINE_SPLIT_RE = re.compile(r"(\n|\\r\\n|\\n)")


def _is_placeholder(raw: str) -> bool:
    s = raw.strip()
    return s.lower() in _PLACEHOLDERS or bool(_ENV_PLACEHOLDER_RE.fullmatch(s))


def _is_scheme_redacted(raw: str) -> bool:
    parts = raw.strip().split(None, 1)
    return len(parts) == 2 and parts[0].lower() in _AUTH_SCHEMES and _is_placeholder(parts[1])


def _is_hws(ch: str) -> bool:
    return ch != "\n" and ch.isspace()


def _coerce_and_cap(value: object, max_len: int | None, max_bytes: int | None) -> tuple[str, bool]:
    if value is None:
        return "", False
    capped = max_len is not None or max_bytes is not None
    char_limit = _MAX_RAW_CHARS + _RAW_TAIL_LOOKAHEAD
    raw_limit = char_limit * 4
    raw_truncated = False
    if isinstance(value, str):
        text = value
    elif isinstance(value, (bytes, bytearray)):
        if capped and len(value) > raw_limit:
            raw = bytes(value[:raw_limit])
            raw_truncated = True
        else:
            raw = bytes(value)
        text = raw.decode("utf-8", errors="replace")
    elif isinstance(value, memoryview):
        try:
            if capped:
                if value.ndim == 1 and value.itemsize == 1:
                    if len(value) > raw_limit:
                        raw = value[:raw_limit].tobytes()
                        raw_truncated = True
                    else:
                        raw = value.tobytes()
                else:
                    try:
                        bview = value.cast("B")
                        if len(bview) > raw_limit:
                            raw = bview[:raw_limit].tobytes()
                            raw_truncated = True
                        else:
                            raw = bview.tobytes()
                    except (TypeError, ValueError):
                        full = value.tobytes()
                        if len(full) > raw_limit:
                            raw = full[:raw_limit]
                            raw_truncated = True
                        else:
                            raw = full
            else:
                raw = value.tobytes()
        except (ValueError, TypeError, BufferError):
            return "<unprintable>", False
        text = raw.decode("utf-8", errors="replace")
    else:
        try:
            text = str(value)
        except Exception:
            return "<unprintable>", False
    if capped and len(text) > char_limit:
        return text[:char_limit], True
    return text, raw_truncated


def _leading_quote(text: str, start: int) -> str:
    if start >= 2 and text[start - 2 : start] == r"\"":
        return r"\""
    if start > 0 and text[start - 1] in "\"'":
        return text[start - 1]
    return ""


def _match_open_quote(text: str, pos: int) -> tuple[str, int]:
    if pos < len(text) and text[pos] in "\"'":
        return text[pos], pos + 1
    if pos + 1 < len(text) and text[pos : pos + 2] == r"\"":
        return r"\"", pos + 2
    return "", pos


def _scan_quoted_end(text: str, start: int, quote: str) -> tuple[int, bool]:
    i, n = start, len(text)
    first_nl = -1
    if quote == r"\"":
        while i < n:
            if text[i] == "\n":
                if first_nl == -1:
                    first_nl = i
                i += 1
                continue
            if text[i] == "\\":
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
            if text[i] == '"':
                return i, False
            i += 1
        return (first_nl if first_nl != -1 else i), False
    while i < n:
        if text[i] == "\n":
            if first_nl == -1:
                first_nl = i
            i += 1
            continue
        if text[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if text[i] == quote:
            return i, True
        i += 1
    return (first_nl if first_nl != -1 else i), False


def _scan_unquoted_end(
    text: str,
    start: int,
    stop: frozenset[str],
    *,
    allow_inner_quotes: bool = False,
) -> int:
    rlen, i, n = len(REDACTED), start, len(text)
    bracket_depth = 0
    brace_depth = 0
    escape_hws = "\\" not in stop and (" " in stop or "\t" in stop)
    while i < n:
        ch = text[i]
        if escape_hws and ch == "\\":
            j = i
            while j < n and text[j] == "\\":
                j += 1
            if (j - i) % 2 == 1 and j < n and _is_hws(text[j]):
                i = j + 1
                continue
            i = j
            continue
        if ch == "[" and text[i : i + rlen].lower() == "[redacted]":
            i += rlen
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            m_env = _ENV_PLACEHOLDER_RE.match(text, i)
            if m_env is not None:
                i = m_env.end()
                continue
        if ch == "\n" and "\n" in stop:
            break
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
            elif "]" in stop:
                break
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
            elif "}" in stop:
                break
        elif bracket_depth == 0 and brace_depth == 0 and ch in stop:
            if allow_inner_quotes and ch in "\"'" and i + 1 < n and (text[i + 1] not in stop or text[i + 1] in "\"'"):
                i += 1
                continue
            break
        i += 1
    return i


def _is_priv_pem_label(label: str) -> bool:
    return (
        bool(label)
        and label.endswith(("PRIVATE KEY", "PRIVATE KEY BLOCK"))
        and all(("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch == " " for ch in label)
    )


def _index_pem_ends(text: str) -> dict[str, list[int]]:
    end_prefix = "-----END "
    ep = text.find(end_prefix)
    if ep == -1:
        return {}
    end_positions: dict[str, list[int]] = {}
    while ep != -1:
        el_start = ep + len(end_prefix)
        el_end = text.find("-----", el_start, el_start + 64)
        if el_end == -1:
            ep = text.find(end_prefix, el_start)
            continue
        elabel = text[el_start:el_end]
        if _is_priv_pem_label(elabel):
            end_positions.setdefault(elabel, []).append(ep)
            ep = text.find(end_prefix, el_end + 5)
        else:
            ep = text.find(end_prefix, el_start)
    return end_positions


def _redact_pem_blocks(text: str) -> str:
    begin = "-----BEGIN "
    pos = text.find(begin)
    if pos == -1:
        return text
    end_positions = _index_pem_ends(text)
    end_cursors: dict[str, int] = {}
    out: list[str] = []
    cursor = 0
    while pos != -1:
        label_start = pos + len(begin)
        label_end = text.find("-----", label_start, label_start + 64)
        if label_end == -1:
            pos = text.find(begin, label_start)
            continue
        label, header_end = text[label_start:label_end], label_end + 5
        if not _is_priv_pem_label(label):
            pos = text.find(begin, label_start)
            continue
        out.extend((text[cursor:pos], REDACTED))
        end_list = end_positions.get(label)
        end_pos = -1
        if end_list is not None:
            idx = end_cursors.get(label, 0)
            while idx < len(end_list) and end_list[idx] < header_end:
                idx += 1
            end_cursors[label] = idx
            if idx < len(end_list):
                end_pos = end_list[idx]
        if end_pos != -1:
            cursor = end_pos + len(label) + 14
            pos = text.find(begin, cursor)
        else:
            next_begin = text.find(begin, header_end)
            if next_begin == -1:
                cursor = len(text)
                break
            cursor = next_begin - 1 if next_begin > header_end and text[next_begin - 1] == "\n" else next_begin
            pos = next_begin
    out.append(text[cursor:])
    return "".join(out)


def _ppk_token_span(line: str, start: int) -> tuple[int, int]:
    j = start
    while j < len(line) and line[j] in " \t":
        j += 1
    return j, _scan_unquoted_end(line, j, _PPK_WS_STOP)


def _find_next_marker(line: str, tag: str, cached: int, pos: int) -> int:
    if cached != -1 and cached < pos:
        return line.find(tag, pos)
    return cached


def _consume_ppk_trailers_at(line: str, pos: int) -> int:
    n = len(line)
    while True:
        j = pos
        while j < n and line[j] in " \t":
            j += 1
        tag = (
            "Private-MAC:"
            if line.startswith("Private-MAC:", j)
            else ("Private-Hash:" if line.startswith("Private-Hash:", j) else "")
        )
        if not tag:
            return pos
        _, pos = _ppk_token_span(line, j + len(tag))


def _scan_ppk_line(line: str, max_inline: int) -> tuple[str, int, bool]:
    n = len(line)
    next_pl = line.find("Private-Lines:")
    next_mac = line.find("Private-MAC:")
    next_hash = line.find("Private-Hash:")
    if next_pl == -1 and next_mac == -1 and next_hash == -1:
        return line, 0, False

    out: list[str] = []
    pos = 0
    rem = 0
    expect_trailers = False
    while True:
        next_pl = _find_next_marker(line, "Private-Lines:", next_pl, pos)
        next_mac = _find_next_marker(line, "Private-MAC:", next_mac, pos)
        next_hash = _find_next_marker(line, "Private-Hash:", next_hash, pos)
        best_idx = -1
        best_tag = ""
        for idx, tag in (
            (next_pl, "Private-Lines:"),
            (next_mac, "Private-MAC:"),
            (next_hash, "Private-Hash:"),
        ):
            if idx != -1 and (best_idx == -1 or idx < best_idx):
                best_idx, best_tag = idx, tag
        if best_idx == -1:
            out.append(line[pos:])
            return "".join(out), rem, expect_trailers

        if best_tag != "Private-Lines:":
            j, k = _ppk_token_span(line, best_idx + len(best_tag))
            out.append(line[pos:best_idx])
            out.append(line[best_idx:k] if _is_placeholder(line[j:k]) else REDACTED)
            pos = k
            continue

        j_cnt, k_cnt = _ppk_token_span(line, best_idx + len(best_tag))
        count_tok = line[j_cnt:k_cnt]
        if not (count_tok.isascii() and count_tok.isdigit()):
            out.append(line[pos:k_cnt])
            pos = k_cnt
            continue

        raw_target = int(count_tok) if len(count_tok) <= 7 else n + max_inline
        inline_target = min(raw_target, n)
        cur, skipped = k_cnt, 0
        saw_marker = False
        saw_trailer = False
        while skipped < inline_target:
            tj = cur
            while tj < n and line[tj] in " \t":
                tj += 1
            if tj >= n:
                break
            if line.startswith(_PPK_MARKERS, tj):
                saw_marker = True
                break
            _, cur = _ppk_token_span(line, tj)
            skipped += 1

        after_tok = cur
        while after_tok < n and line[after_tok] in " \t":
            after_tok += 1
        if after_tok < n and line.startswith(_PPK_TRAILERS, after_tok):
            cur = _consume_ppk_trailers_at(line, after_tok)
            saw_marker = True
            saw_trailer = True

        out.append(line[pos:best_idx])
        out.append(REDACTED)
        pos = after_tok if (not saw_marker and after_tok >= n) else cur
        if saw_trailer:
            rem = 0
            expect_trailers = True
        elif saw_marker:
            rem = 0
            expect_trailers = False
        elif skipped >= raw_target:
            rem = 0
            expect_trailers = True
        else:
            rem = min(raw_target - skipped, max_inline)
            expect_trailers = True


def _redact_ppk_blocks(text: str) -> str:
    if "Private-Lines:" not in text and "Private-MAC:" not in text and "Private-Hash:" not in text:
        return text
    parts = _PPK_LINE_SPLIT_RE.split(text)
    if len(parts) % 2 == 1:
        parts.append("")
    out: list[str] = []
    n_lines = len(parts) // 2
    i = 0
    rem = 0
    expect_trailers = False
    while i < n_lines:
        line, sep = parts[2 * i], parts[2 * i + 1]
        if rem > 0:
            stripped = line.lstrip()
            if not stripped.startswith(_PPK_TRAILERS) and "Private-Lines:" not in line:
                if stripped:
                    rem -= 1
                i += 1
                continue
            rem = 0
        if expect_trailers and line.lstrip().startswith(_PPK_TRAILERS):
            rest_pos = _consume_ppk_trailers_at(line, 0)
            if rest_pos >= len(line) or not line[rest_pos:].strip(" \t"):
                i += 1
                continue
            line = line[rest_pos:]
        redacted_line, rem, expect_trailers = _scan_ppk_line(line, n_lines - (i + 1))
        out.append(redacted_line + sep)
        i += 1
    return "".join(out)


def _scan_url_auth_end(text: str, auth_start: int) -> int:
    rlen, i, n = len(REDACTED), auth_start, len(text)
    bracket_depth = 0
    brace_depth = 0
    saw_colon = False
    while i < n:
        ch = text[i]
        if ch == "[" and text[i : i + rlen].lower() == "[redacted]":
            i += rlen
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            m_env = _ENV_PLACEHOLDER_RE.match(text, i)
            if m_env is not None:
                i = m_env.end()
                continue
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
        elif bracket_depth == 0 and brace_depth == 0:
            if ch in _URL_AUTH_HARD_STOP:
                break
            if ch in _URL_AUTH_SOFT_STOP:
                j = i + 1
                while j < n and text[j] in _URL_AUTH_SOFT_STOP:
                    j += 1
                if j < n and _URL_SCHEME_RE.match(text, j) is not None:
                    break
                if not saw_colon:
                    break
                i = j
                continue
            if ch == ":":
                saw_colon = True
        i += 1
    return i


def _redact_jwts(text: str) -> str:
    """Redact 3-segment ``eyJ...`` JWTs in strictly linear O(N) time."""
    if ".eyJ" not in text:
        return text
    n = len(text)
    out: list[str] = []
    emit = 0
    pos = 0
    min_left = 0
    while (dot := text.find(".eyJ", pos)) != -1:
        seg1_lo = dot
        while seg1_lo > min_left and text[seg1_lo - 1] in _B64U_CHARS:
            seg1_lo -= 1
        m1 = _JWT_SEG1_RE.search(text, seg1_lo, dot)
        if m1 is None or dot - (m1.start() + 3) < 8:
            pos = dot + 4
            min_left = dot + 1
            continue
        seg2_end = dot + 4
        while seg2_end < n and text[seg2_end] in _B64U_CHARS:
            seg2_end += 1
        if seg2_end - (dot + 4) < 8 or seg2_end >= n or text[seg2_end] != ".":
            pos = seg2_end
            min_left = dot + 1
            continue
        seg3_start = seg2_end + 1
        seg3_end = seg3_start
        while seg3_end < n and text[seg3_end] in _B64U_CHARS:
            seg3_end += 1
        if seg3_end - seg3_start < 8:
            pos = seg2_end
            min_left = dot + 1
            continue
        out.extend((text[emit : m1.start()], REDACTED))
        emit = seg3_end
        pos = seg3_end
        min_left = seg3_end
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _is_ascii_port(raw: str) -> bool:
    return 1 <= len(raw) <= 5 and raw.isascii() and raw.isdigit()


def _is_truncated_url_userinfo(auth: str) -> bool:
    if not auth or _is_placeholder(auth):
        return False
    if auth.startswith("["):
        close = auth.find("]")
        if close == -1:
            return False
        rest = auth[close + 1 :]
        if not rest:
            return False
        if rest.startswith(":") and _is_ascii_port(rest[1:]):
            return False
        return True
    colon = auth.find(":")
    if colon == -1:
        return True
    return not _is_ascii_port(auth[colon + 1 :])


def _redact_url_userinfo(text: str, *, raw_truncated: bool = False) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while (m := _URL_SCHEME_RE.search(text, pos)) is not None:
        auth_start = m.end()
        auth_end = _scan_url_auth_end(text, auth_start)
        at = text.rfind("@", auth_start, auth_end)
        if at <= auth_start:
            if raw_truncated and auth_end == n and _is_truncated_url_userinfo(text[auth_start:auth_end]):
                out.extend((text[pos:auth_start], REDACTED))
                pos = auth_end
                continue
            out.append(text[pos:auth_end])
            pos = auth_end
            continue
        out.extend((text[pos:auth_start], REDACTED))
        pos = at
    out.append(text[pos:])
    return "".join(out)


def _redact_auth_value(raw: str) -> str:
    if _is_placeholder(raw) or _is_scheme_redacted(raw):
        return raw
    parts = raw.strip().split(None, 1)
    return f"{parts[0]} {REDACTED}" if len(parts) == 2 and parts[0].lower() in _AUTH_SCHEMES else REDACTED


def _scan_auth_scheme_tail(text: str, scheme: str, val_end: int, stop: frozenset[str]) -> tuple[str, int]:
    after_ws = val_end
    while after_ws < len(text) and _is_hws(text[after_ws]):
        after_ws += 1
    if after_ws >= len(text) or text[after_ws] == "\n":
        return _redact_auth_value(scheme), val_end
    if scheme.lower() in _MULTI_TOKEN_AUTH_SCHEMES:
        tok_end = _scan_unquoted_end(text, after_ws, _MULTI_TOKEN_AUTH_STOP)
        tok = text[after_ws:tok_end]
        return (f"{scheme} {tok}" if _is_placeholder(tok) else f"{scheme} {REDACTED}"), tok_end
    quote, q_start = _match_open_quote(text, after_ws)
    if quote:
        tok_end, closed = _scan_quoted_end(text, q_start, quote)
        tok = text[q_start:tok_end]
        inner = tok if _is_placeholder(tok) else REDACTED
        return f"{scheme} {quote}{inner}{quote}", tok_end + (len(quote) if closed else 0)
    tok_end = _scan_unquoted_end(text, after_ws, stop, allow_inner_quotes=stop is _UNQUOTED_STOP)
    if tok_end > after_ws:
        tok = text[after_ws:tok_end]
        return (f"{scheme} {tok}" if _is_placeholder(tok) else f"{scheme} {REDACTED}"), tok_end
    return _redact_auth_value(scheme), val_end


def _redact_headers(text: str) -> str:
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    while (m := _HEADER_RE.search(text, search_pos)) is not None:
        start, val_start = m.start(), m.end()
        lead = _leading_quote(text, start)
        trail, name, sep = m.group("trail"), m.group("name").lower(), m.group("sep")
        bad_left = not lead and start > 0 and (text[start - 1].isalnum() or text[start - 1] in "_-")
        if bad_left or (trail and lead != trail):
            search_pos = val_start
            continue
        val_end_ws = val_start
        while val_end_ws < len(text) and _is_hws(text[val_end_ws]):
            val_end_ws += 1
        if val_end_ws >= len(text):
            break
        out.append(text[emit_pos:val_end_ws])
        enclosing, is_auth = (lead if lead and not trail else ""), "authorization" in name
        if not enclosing:
            quote, q_start = _match_open_quote(text, val_end_ws)
            if quote:
                val_end, closed = _scan_quoted_end(text, q_start, quote)
                raw = text[q_start:val_end]
                repl = _redact_auth_value(raw) if is_auth else (raw if _is_placeholder(raw) else REDACTED)
                out.append(quote + repl + quote)
                emit_pos = val_end + (len(quote) if closed else 0)
                search_pos = emit_pos
                continue
        if enclosing:
            val_end, closed = _scan_quoted_end(text, val_end_ws, enclosing)
            raw = text[val_end_ws:val_end]
            repl = _redact_auth_value(raw) if is_auth else (raw if _is_placeholder(raw) else REDACTED)
            out.append(repl + ("" if closed else enclosing))
            emit_pos = val_end
            search_pos = emit_pos
            continue
        stop = _UNQUOTED_STOP if trail or ("=" in sep and name != "http.extraheader") else _NL_STOP
        inner_q = stop is _UNQUOTED_STOP
        val_end = _scan_unquoted_end(text, val_end_ws, stop, allow_inner_quotes=inner_q)
        raw = text[val_end_ws:val_end]
        if is_auth and inner_q and raw.lower() in _AUTH_SCHEMES and val_end < len(text) and _is_hws(text[val_end]):
            repl, val_end = _scan_auth_scheme_tail(text, raw, val_end, stop)
            out.append(repl)
            emit_pos = val_end
            search_pos = emit_pos
            continue
        out.append(_redact_auth_value(raw) if is_auth else (raw if _is_placeholder(raw) else REDACTED))
        emit_pos = val_end
        search_pos = emit_pos
    out.append(text[emit_pos:])
    return "".join(out)


def _is_already_redacted_header(raw: str) -> bool:
    stripped = raw.strip()
    if ";" in stripped or "\n" in stripped or (colon := stripped.find(":")) <= 0:
        return False
    header, value = stripped[:colon].strip().lower(), stripped[colon + 1 :].strip()
    return header in _HEADER_NAMES and (
        _is_placeholder(value) or ("authorization" in header and _is_scheme_redacted(value))
    )


def _looks_like_header(raw: str) -> bool:
    stripped = raw.lstrip()
    colon = stripped.find(":")
    if colon <= 0 or any(ch.isspace() for ch in stripped[:colon]):
        return False
    return not stripped[colon:].startswith(("://", r":\/", r":\\/"))


def _looks_like_header_at(text: str, pos: int) -> bool:
    """Bounded O(1) prefix check for unquoted ``-H``/``-sH`` header candidates."""
    n = len(text)
    i = pos
    while i < n and _is_hws(text[i]):
        i += 1
    start = i
    limit = min(n, start + _MAX_HEADER_NAME_LEN + 1)
    while i < limit:
        ch = text[i]
        if ch == ":":
            if i <= start:
                return False
            return not text[i:].startswith(("://", r":\/", r":\\/"))
        if ch.isspace():
            return False
        i += 1
    return False


def _extend_cli_shell_arg(
    text: str,
    start: int,
    no_close_after: dict[str, int],
) -> tuple[int, list[str]]:
    """Consume adjacent quoted/unquoted shell fragments in O(N) amortized time."""
    n = len(text)
    cur = start
    extra: list[str] = []
    while cur < n and text[cur] not in _CLI_SHELL_DELIM:
        q2, q2_start = _match_open_quote(text, cur)
        if q2:
            if q2 in no_close_after and q2_start >= no_close_after[q2]:
                break
            q2_end, closed2 = _scan_quoted_end(text, q2_start, q2)
            if not closed2:
                no_close_after[q2] = q2_start
                break
            extra.append(text[q2_start:q2_end])
            cur = q2_end + len(q2)
            continue
        seg_end = _scan_unquoted_end(text, cur, _CLI_STOP)
        if seg_end == cur:
            break
        extra.append(text[cur:seg_end])
        cur = seg_end
    return cur, extra


def _redact_cli_flags(text: str) -> str:
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    no_close_after: dict[str, int] = {}
    while (m := _CLI_FLAG_RE.search(text, search_pos)) is not None:
        val_start = m.end()
        if val_start >= len(text):
            break
        long_flag = m.group("flag")
        if long_flag is not None:
            raw_flag = long_flag
            sep = m.group("sep")
            is_short = False
        else:
            raw_flag = m.group("sflag")
            sep = m.group("ssep")
            is_short = True
        is_argv = sep.startswith((r"\"", '"', "'"))
        if is_argv:
            lead_q = r"\"" if sep.startswith(r"\"") else sep[0]
            start = m.start()
            if start < len(lead_q) or text[start - len(lead_q) : start] != lead_q:
                search_pos = val_start
                continue
        quote, q_start = _match_open_quote(text, val_start)
        if is_argv and not quote:
            search_pos = val_start
            continue
        flag = raw_flag.lower()
        is_short_header = is_short and raw_flag.endswith("H")
        is_header_flag = flag == "--header" or is_short_header
        is_user_flag = flag == "--user" or (is_short and flag.endswith("u"))
        if not quote and is_short_header and not _looks_like_header_at(text, val_start):
            search_pos = val_start
            continue
        out.append(text[emit_pos:val_start])
        multi_frag = False
        if quote:
            val_end, closed = _scan_quoted_end(text, q_start, quote)
            raw, next_pos = text[q_start:val_end], val_end + (len(quote) if closed else 0)
            if not is_argv and closed:
                ext_end, extra = _extend_cli_shell_arg(text, next_pos, no_close_after)
                if extra:
                    raw = raw + "".join(extra)
                    next_pos = ext_end
                    multi_frag = True
        else:
            stop = _NL_STOP if is_header_flag else _CLI_STOP
            val_end = _scan_unquoted_end(text, val_start, stop)
            raw, next_pos = text[val_start:val_end], val_end
            if not is_argv and not is_header_flag:
                ext_end, extra = _extend_cli_shell_arg(text, next_pos, no_close_after)
                if extra:
                    raw = raw + "".join(extra)
                    next_pos = ext_end
                    multi_frag = True
        keep = _is_placeholder(raw)
        if not keep and is_user_flag:
            colon = raw.find(":")
            keep = colon == -1 or _is_placeholder(raw[colon + 1 :])
        elif not keep and is_header_flag:
            keep = (is_short_header and not _looks_like_header(raw)) or _is_already_redacted_header(raw)
        if multi_frag:
            out.append(text[val_start:next_pos] if keep else REDACTED)
        else:
            repl = raw if keep else REDACTED
            out.append((quote + repl + quote) if quote else repl)
        emit_pos = next_pos
        search_pos = emit_pos
    out.append(text[emit_pos:])
    return "".join(out)


def _looks_like_basic_b64_cred(tok: str) -> bool:
    if len(tok) % 4 == 1 or "-" in tok:
        return False
    padded = tok + "=" * ((-len(tok)) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), validate=True)
        decoded = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    if ":" not in decoded or not decoded.isprintable():
        return False
    user, _, pwd = decoded.partition(":")
    if not user and len(pwd) < 3:
        return False
    return base64.b64encode(raw).decode("ascii").rstrip("=") == tok


def _redact_bearer_basic(text: str) -> str:
    lower = text.lower()
    if "bearer" in lower:
        out: list[str] = []
        emit_pos = 0
        search_pos = 0
        while (m := _BEARER_PREFIX_RE.search(text, search_pos)) is not None:
            start, val_start = m.start(), m.end()
            if val_start >= len(text):
                break
            prefix = m.group("prefix")
            min_len = 4 if len(prefix) > 6 else 6
            quote, q_start = _match_open_quote(text, val_start)
            if quote:
                if quote == _leading_quote(text, start):
                    search_pos = val_start
                    continue
                val_end, closed = _scan_quoted_end(text, q_start, quote)
                raw = text[q_start:val_end]
                if _is_placeholder(raw) or len(raw.rstrip(".:!?")) < min_len:
                    search_pos = val_start
                    continue
                out.extend((text[emit_pos:val_start], quote, REDACTED, quote))
                emit_pos = val_end + (len(quote) if closed else 0)
                search_pos = emit_pos
                continue
            val_end = _scan_unquoted_end(text, val_start, _BEARER_STOP, allow_inner_quotes=True)
            raw = text[val_start:val_end]
            if not raw or raw[0] in "(<" or _is_placeholder(raw) or len(raw.rstrip(".:!?")) < min_len:
                search_pos = val_start
                continue
            out.extend((text[emit_pos:start], prefix, " ", REDACTED))
            emit_pos = val_end
            search_pos = emit_pos
        out.append(text[emit_pos:])
        text = "".join(out)
    if "basic" in lower:

        def _sub_basic(m: re.Match[str]) -> str:
            tok = m.group(2)
            b64 = any(ch.isdigit() or ch in "+/=_" for ch in tok) or any(ch.isupper() for ch in tok[1:])
            if not b64:
                b64 = _looks_like_basic_b64_cred(tok)
            return f"{m.group(1)} {REDACTED}" if b64 and not _is_placeholder(tok) else m.group(0)

        text = _BASIC_RE.sub(_sub_basic, text)
    return text


def _redact_kv_secrets(text: str) -> str:
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    while (m := _KV_SECRET_RE.search(text, search_pos)) is not None:
        trail, val_start = m.group("trail"), m.end()
        if val_start >= len(text):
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
        while val_end_ws < len(text) and _is_hws(text[val_end_ws]):
            val_end_ws += 1
        if val_end_ws >= len(text):
            break
        out.append(text[emit_pos:val_end_ws])
        quote, q_start = _match_open_quote(text, val_end_ws)
        if quote:
            val_end, closed = _scan_quoted_end(text, q_start, quote)
            raw = text[q_start:val_end]
            repl = raw if (_is_placeholder(raw) or _is_scheme_redacted(raw)) else REDACTED
            out.append(quote + repl + quote)
            emit_pos = val_end + (len(quote) if closed else 0)
            search_pos = emit_pos
            continue
        val_end = _scan_unquoted_end(text, val_end_ws, _UNQUOTED_STOP, allow_inner_quotes=True)
        raw = text[val_end_ws:val_end]
        if raw.lower() in ("bearer", "basic") and val_end < len(text) and _is_hws(text[val_end]):
            repl, val_end = _scan_auth_scheme_tail(text, raw, val_end, _UNQUOTED_STOP)
            out.append(repl)
            emit_pos = val_end
            search_pos = emit_pos
            continue
        out.append(raw if _is_placeholder(raw) else REDACTED)
        emit_pos = val_end
        search_pos = emit_pos
    out.append(text[emit_pos:])
    return "".join(out)


def _redact_truncated_token_tail(text: str) -> str:
    i = len(text)
    while i > 0 and text[i - 1] not in " \t\n\"'<>":
        i -= 1
    m = _TRUNCATED_TOKEN_PREFIX_RE.search(text, i)
    if m is None:
        return text
    return text[: m.start()] + REDACTED


def _cut_atomic_redacted(text: str, cut: int) -> str:
    rlen = len(REDACTED)
    idx = text.find(REDACTED, max(0, cut - rlen + 1), cut + rlen - 1)
    return text[: idx if idx != -1 and idx < cut < idx + rlen else cut]


def _apply_limits(text: str, max_len: int | None, max_bytes: int | None) -> str:
    raw_bytes = text.encode("utf-8") if max_bytes is not None else b""
    if not (max_len is not None and len(text) > max_len) and not (max_bytes is not None and len(raw_bytes) > max_bytes):
        return text
    suffix = _ELLIPSIS if (max_len is None or max_len > 3) and (max_bytes is None or max_bytes > 3) else ""
    cut = len(text)
    if max_len is not None:
        cut = min(cut, max_len - len(suffix))
    if max_bytes is not None:
        cut = min(cut, len(raw_bytes[: max_bytes - len(suffix)].decode("utf-8", errors="ignore")))
    return _cut_atomic_redacted(text, cut) + suffix


def sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = DEFAULT_MAX_LEN,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Scrub control characters, redact secrets, and truncate diagnostic text."""
    if (max_len is not None and max_len <= 0) or (max_bytes is not None and max_bytes <= 0):
        return ""
    capped = max_len is not None or max_bytes is not None
    text, raw_truncated = _coerce_and_cap(value, max_len, max_bytes)
    if not text:
        return ""
    text = text.replace("\r\n", "\n").translate(_PRE_ANSI_TRANSLATE)
    if any(ch in text for ch in _C1_ANSI_CHARS):
        for pattern in _ANSI_RES:
            text = pattern.sub("", text)
    text = _redact_ppk_blocks(_redact_pem_blocks(text.translate(_CONTROL_TRANSLATE)))
    for hint, pattern, repl in _TOKEN_RULES:
        if hint in text:
            text = pattern.sub(repl, text)
    if ".eyJ" in text:
        text = _redact_jwts(text)
    if raw_truncated:
        text = _redact_truncated_token_tail(text)
    if "://" in text or r":\/" in text or r":\\/" in text:
        text = _redact_url_userinfo(text, raw_truncated=raw_truncated)
    if ":" in text or "=" in text:
        text = _redact_headers(text)
    if "-" in text:
        text = _redact_cli_flags(text)
    if ":" in text or "=" in text:
        text = _redact_kv_secrets(text)
    text = _redact_bearer_basic(text)
    if capped and len(text) > _MAX_RAW_CHARS:
        text = _cut_atomic_redacted(text, _MAX_RAW_CHARS)
    if single_line:
        text = _WS_RE.sub(" ", text).strip()
    return _apply_limits(text, max_len, max_bytes)
