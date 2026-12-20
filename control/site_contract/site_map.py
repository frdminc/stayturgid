"""Load and validate Site Contract v1 ``site-map.yml`` files.

Phase C4 consumes only contract paths used by ``site-init`` and ``site-sync``.
Serverapp mappings are validated and retained for Phase D, but never acted on
here.
"""

from __future__ import annotations

import errno
import math
import os
import re
import stat
import string
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

try:
    import yaml
except ModuleNotFoundError as exc:  # pragma: no cover - dependency guard
    raise SystemExit(
        "error: PyYAML is required for site-map.yml support "
        "(install ansible-core, or use the project test venv: just test-venv)"
    ) from exc

MAP_FILENAME = "site-map.yml"
PRODUCT = "stayturgid"

MAX_SITE_MAP_BYTES = 1024 * 1024
MAX_YAML_NODES = 10_000
MAX_YAML_ALIASES = 256
MAX_YAML_DEPTH = 64
MAX_YAML_INT_BITS = 14_284
MAX_YAML_INT_LITERAL_LEN = 15_000
MAX_YAML_FLOAT_LITERAL_LEN = 4_310
MAX_PEM_HEADER_SCAN = 128
MAX_UNQUOTE_PASSES = 5
MAX_ERROR_MESSAGE_LEN = 4_096

DEFAULT_PATHS = {
    "inventory": "inventory/hosts.yml",
    "registry_ports": "registry/ports.yml",
    "registry_paths": "registry/paths.yml",
}
ALLOWED_TOP_LEVEL_KEYS = frozenset({"contract_version", "paths", "serverapps"})
ALLOWED_PATH_KEYS = frozenset(DEFAULT_PATHS)
ALLOWED_SERVERAPPS = frozenset(
    {
        "caddy",
        "vector",
        "openobserve",
        "victoriametrics",
        "blackbox_exporter",
        "grafana",
        "olivetin",
        "landing",
    }
)
ALLOWED_SERVERAPP_KEYS = frozenset({"config", "fragment_dir", "mode"})
ALLOWED_SERVERAPP_MODES = frozenset({"own", "inject", "off"})

_MACOS_PRIVATE_ROOT_LINKS = frozenset({"var", "tmp", "etc"})
_ASCII_LOWER_TRANS = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_SCHEME_CHARS = frozenset(string.ascii_letters + string.digits + "+_.-")
_HOST_CHARS = frozenset(string.ascii_letters + string.digits + ".-")
_IPV6_CHARS = frozenset(string.hexdigits + ":.%")
_PEM_LABEL_CHARS = frozenset(string.ascii_letters + string.digits + " _-")
_AUTH_DELIM_CHARS = frozenset(" \n,;)]}\"'")
_ENCODED_SPLIT_CHARS = frozenset(" \n\"'<>()[]{}`&,;")
_ANSI_STRING_STARTERS = frozenset("]PX^_")
_C1_STRING_STARTERS = frozenset("\x9d\x90\x98\x9e\x9f")
_MULTI_TOKEN_AUTH_SCHEMES = frozenset({"digest", "aws4-hmac-sha256"})
_URL_SPLIT_PREDECESSORS = frozenset(",;=&")
_SECRET_KV_KEYS = frozenset(
    {
        "access_token",
        "id_token",
        "refresh_token",
        "auth_token",
        "session_token",
        "bearer_token",
        "csrf_token",
        "xsrf_token",
        "token",
        "api_key",
        "apikey",
        "x_api_key",
        "access_key",
        "secret_key",
        "private_key",
        "client_secret",
        "secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "auth",
        "authorization",
        "proxy_authorization",
        "bearer",
        "credential",
        "credentials",
        "jwt",
        "session",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "sig",
        "signature",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "code",
        "key",
    }
)
_SECRET_KV_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_apikey",
    "_api_key",
    "_access_key",
    "_private_key",
    "_secret_key",
    "_signing_key",
    "_auth_key",
    "_session_key",
    "_jsessionid",
    "_sessionid",
    "_signature",
)
_CONTROL_OR_ESC_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_URL_STOP_RE = re.compile(r"[ \n\"'<>)\]}`]")


def _is_control_char(ch: str) -> bool:
    code = ord(ch)
    return code < 0x20 or 0x7F <= code <= 0x9F


def _has_control_chars(text: str) -> bool:
    return any(_is_control_char(ch) for ch in text)


def _is_valid_utf8_str(text: str) -> bool:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return False
    return True


def _strip_ansi_and_controls(text: str) -> str:
    """Strip ANSI/ECMA-48 escape sequences and C0/DEL/C1 controls in O(N).

    Preserves ``\\n`` (normalizing ``\\r\\n`` and ``\\r`` to ``\\n``) and turns
    ``\\t`` into a space so multiline PEM and header scrubbers retain line
    boundaries before final single-line normalization.
    """
    if _CONTROL_OR_ESC_RE.search(text) is None:
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\x1b":
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if nxt in _ANSI_STRING_STARTERS:
                j = i + 2
                is_osc = nxt == "]"
                end_pos = n
                while j < n:
                    c = text[j]
                    if is_osc and c == "\x07":
                        end_pos = j + 1
                        break
                    if c == "\x9c":
                        end_pos = j + 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        end_pos = j + 2
                        break
                    j += 1
                i = end_pos
                continue
            nxt_code = ord(nxt)
            if 0x20 <= nxt_code <= 0x2E:
                j = i + 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if 0x30 <= nxt_code <= 0x7E:
                i += 2
                continue
            i += 1
            continue
        if ch == "\x9b":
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
        if ch in _C1_STRING_STARTERS:
            j = i + 1
            is_osc = ch == "\x9d"
            end_pos = n
            while j < n:
                c = text[j]
                if is_osc and c == "\x07":
                    end_pos = j + 1
                    break
                if c == "\x9c":
                    end_pos = j + 1
                    break
                if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    end_pos = j + 2
                    break
                j += 1
            i = end_pos
            continue
        if ch == "\r":
            out.append("\n")
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue
        if ch == "\n":
            out.append("\n")
            i += 1
            continue
        if ch == "\t":
            out.append(" ")
            i += 1
            continue
        if _is_control_char(ch):
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scrub_pem_blocks(text: str) -> str:
    """Redact PEM blocks in O(N), capping header scans at ``min(n, start + 128)``."""
    marker = "-----BEGIN "
    marker_len = len(marker)
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        pos = text.find(marker, i)
        if pos == -1:
            out.append(text[i:])
            break
        out.append(text[i:pos])
        scan_limit = min(n, pos + MAX_PEM_HEADER_SCAN)
        header_end = text.find("-----", pos + marker_len, scan_limit)
        if header_end == -1:
            out.append(marker)
            i = pos + marker_len
            continue
        label = text[pos + marker_len : header_end]
        if not label or any(ch not in _PEM_LABEL_CHARS for ch in label):
            out.append(marker)
            i = pos + marker_len
            continue
        end_marker = f"-----END {label}-----"
        end_pos = text.find(end_marker, header_end + 5)
        out.append("[REDACTED PEM]")
        if end_pos == -1:
            i = n
            break
        i = end_pos + len(end_marker)
    return "".join(out)


def _is_ascii_ident_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _scrub_auth_headers(text: str) -> str:
    """Redact ``Authorization:`` and ``Proxy-Authorization:`` values in O(N)."""
    lower = text.translate(_ASCII_LOWER_TRANS)
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        pos = lower.find("authorization", i)
        if pos == -1:
            out.append(text[i:])
            break
        if pos > 0 and _is_ascii_ident_char(text[pos - 1]):
            out.append(text[i : pos + 13])
            i = pos + 13
            continue
        j = pos + 13
        if j < n and text[j] in ("'", '"'):
            j += 1
        while j < n and text[j] == " ":
            j += 1
        if j >= n or text[j] != ":":
            out.append(text[i : pos + 13])
            i = pos + 13
            continue
        j += 1
        while j < n and text[j] == " ":
            j += 1
        out.append(text[i:j])
        if j >= n or text[j] == "\n":
            i = j
            continue
        if text[j] in ("'", '"'):
            quote = text[j]
            out.append(quote)
            k = j + 1
            while k < n and text[k] != quote and text[k] != "\n":
                k += 1
            if k > j + 1:
                out.append("<redacted>")
            i = k
            continue
        tok1_start = j
        k = j
        while k < n and text[k] not in _AUTH_DELIM_CHARS:
            k += 1
        if k == tok1_start:
            i = j
            continue
        tok1_lower = lower[tok1_start:k]
        if tok1_lower in _MULTI_TOKEN_AUTH_SCHEMES:
            while k < n and text[k] not in "\n)]}":
                k += 1
            out.append("<redacted>")
            i = k
            continue
        end_pos = k
        sp = k
        while sp < n and text[sp] == " ":
            sp += 1
        if sp > k and sp < n and text[sp] in ("'", '"'):
            quote = text[sp]
            tok2_end = sp + 1
            while tok2_end < n and text[tok2_end] != quote and text[tok2_end] != "\n":
                tok2_end += 1
            if tok2_end < n and text[tok2_end] == quote:
                tok2_end += 1
            end_pos = tok2_end
        elif sp > k and sp < n and text[sp] not in _AUTH_DELIM_CHARS and text[sp] not in "([{":
            tok2_end = sp
            while tok2_end < n and text[tok2_end] not in _AUTH_DELIM_CHARS:
                tok2_end += 1
            if tok2_end > sp:
                end_pos = tok2_end
        out.append("<redacted>")
        i = end_pos
    return "".join(out)


def _should_split_url_before(before: str) -> bool:
    if "@" in before or "/" in before or ":" not in before:
        return True
    _, tail = before.rsplit(":", 1)
    return tail.isdigit()


def _is_clean_host_port(host_port: str) -> bool:
    """Return True if ``host_port`` is a valid host or ``[ipv6]`` with optional port 1..65535."""
    if not host_port:
        return False
    if host_port.startswith("["):
        rb = host_port.find("]")
        if rb == -1:
            return False
        ipv6 = host_port[1:rb]
        if not ipv6 or ":" not in ipv6 or any(ch not in _IPV6_CHARS for ch in ipv6):
            return False
        rest = host_port[rb + 1 :]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        port = rest[1:]
        return (
            bool(port)
            and port.isascii()
            and port.isdigit()
            and not port.startswith("0")
            and len(port) <= 5
            and 1 <= int(port) <= 65535
        )
    if ":" in host_port:
        if host_port.count(":") != 1:
            return False
        host, port = host_port.split(":", 1)
        if (
            not port
            or not port.isascii()
            or not port.isdigit()
            or port.startswith("0")
            or len(port) > 5
            or not (1 <= int(port) <= 65535)
        ):
            return False
    else:
        host = host_port
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    if any(ch not in _HOST_CHARS for ch in host):
        return False
    return all(label and not label.startswith("-") and not label.endswith("-") for label in host.split("."))


def _is_secret_kv_key(norm_key: str) -> bool:
    return norm_key in _SECRET_KV_KEYS or norm_key.endswith(_SECRET_KV_SUFFIXES)


def _has_secret_kv(text: str, lower: str, start: int, end: int) -> bool:
    """Return True if ``text[start:end]`` contains a secret-like ``key=value`` parameter in O(N)."""
    pos = start
    while pos < end:
        eq = text.find("=", pos, end)
        if eq == -1:
            return False
        key_start = pos
        for sep in ("&", ";", "?", "#"):
            idx = text.rfind(sep, key_start, eq)
            if idx != -1 and idx + 1 > key_start:
                key_start = idx + 1
        if eq > key_start:
            raw_key = lower[key_start:eq]
            if "%" in raw_key and len(raw_key) <= 128:
                raw_key = _multi_unquote(raw_key).translate(_ASCII_LOWER_TRANS)
            if _is_secret_kv_key(raw_key.replace("-", "_")):
                return True
        pos = eq + 1
    return False


def _scrub_urls_and_fragments(text: str) -> str:
    """Scrub URL userinfo/path-params/query/fragment and bare ``?``/``#`` secret parameters in O(N)."""
    n = len(text)
    out: list[str] = []
    i = 0
    next_stop = -1
    next_q = text.find("?", 0)
    next_h = text.find("#", 0)
    while i < n:
        pos = text.find("://", i)
        if pos == -1:
            out.append(text[i:])
            break
        scheme_start = pos
        while scheme_start > i and text[scheme_start - 1] in _SCHEME_CHARS:
            scheme_start -= 1
        if scheme_start == pos:
            out.append(text[i : pos + 3])
            i = pos + 3
            continue
        out.append(text[i:scheme_start])
        body_start = pos + 3
        if next_stop < body_start:
            stop_match = _URL_STOP_RE.search(text, body_start)
            next_stop = n if stop_match is None else stop_match.start()
        url_end = next_stop
        if next_q != -1 and next_q < body_start:
            next_q = text.find("?", body_start)
        if next_h != -1 and next_h < body_start:
            next_h = text.find("#", body_start)
        q_pos = next_q if next_q != -1 and next_q < url_end else -1
        h_pos = next_h if next_h != -1 and next_h < url_end else -1
        if q_pos == -1:
            qf_pos = url_end if h_pos == -1 else h_pos
        elif h_pos == -1:
            qf_pos = q_pos
        else:
            qf_pos = min(q_pos, h_pos)
        scan = body_start
        while True:
            next_sep = text.find("://", scan, qf_pos)
            if next_sep == -1:
                break
            next_scheme = next_sep
            while next_scheme > body_start and text[next_scheme - 1] in _SCHEME_CHARS:
                next_scheme -= 1
            if next_scheme > body_start and next_scheme < next_sep and text[next_scheme - 1] in _URL_SPLIT_PREDECESSORS:
                before = text[body_start : next_scheme - 1]
                if _should_split_url_before(before):
                    url_end = next_scheme - 1
                    q_pos = next_q if next_q != -1 and next_q < url_end else -1
                    h_pos = next_h if next_h != -1 and next_h < url_end else -1
                    break
            scan = next_sep + 3

        raw_rest = text[body_start:url_end]
        rel_q = -1 if q_pos == -1 else q_pos - body_start
        rel_h = -1 if h_pos == -1 else h_pos - body_start
        if rel_q == -1:
            split_idx = len(raw_rest) if rel_h == -1 else rel_h
        elif rel_h == -1:
            split_idx = rel_q
        else:
            split_idx = min(rel_q, rel_h)
        authority_and_path = raw_rest[:split_idx]
        has_query = rel_q != -1 and (rel_h == -1 or rel_q < rel_h)
        has_fragment = rel_h != -1

        if "@" in authority_and_path:
            last_nonslash_at = -1
            search_end = len(authority_and_path)
            while True:
                cand = authority_and_path.rfind("@", 0, search_end)
                if cand == -1:
                    break
                if cand == 0 or authority_and_path[cand - 1] != "/":
                    last_nonslash_at = cand
                    break
                search_end = cand
            if last_nonslash_at != -1:
                authority_and_path = "<redacted>" + authority_and_path[last_nonslash_at:]
            else:
                first_slash = authority_and_path.find("/")
                if first_slash == -1 or not _is_clean_host_port(authority_and_path[:first_slash]):
                    last_at = authority_and_path.rfind("@")
                    authority_and_path = "<redacted>" + authority_and_path[last_at:]

        path_start = authority_and_path.find("/")
        if path_start != -1:
            semi_idx = authority_and_path.find(";", path_start)
            if semi_idx != -1:
                authority_and_path = authority_and_path[: semi_idx + 1] + "<redacted>"

        out.append(text[scheme_start:body_start])
        out.append(authority_and_path)
        if has_query:
            out.append("?<redacted>")
        if has_fragment:
            out.append("#<redacted>")
        i = url_end

    joined = "".join(out)
    if "?" not in joined and "#" not in joined:
        return joined
    lower = joined.translate(_ASCII_LOWER_TRANS)
    m = len(joined)
    frag_out: list[str] = []
    j = 0
    next_stop = -1
    next_q = joined.find("?", 0)
    next_h = joined.find("#", 0)
    while j < m:
        if next_q != -1 and next_q < j:
            next_q = joined.find("?", j)
        if next_h != -1 and next_h < j:
            next_h = joined.find("#", j)
        if next_q == -1:
            pos = next_h
        elif next_h == -1:
            pos = next_q
        else:
            pos = min(next_q, next_h)
        if pos == -1:
            frag_out.append(joined[j:])
            break
        marker = joined[pos]
        if next_stop < pos + 1:
            stop_match = _URL_STOP_RE.search(joined, pos + 1)
            next_stop = m if stop_match is None else stop_match.start()
        end_pos = next_stop
        if marker == "?" and next_h != -1 and next_h < end_pos:
            end_pos = next_h
        if end_pos > pos + 1 and _has_secret_kv(joined, lower, pos + 1, end_pos):
            frag_out.append(joined[j:pos])
            frag_out.append(marker + "<redacted>")
        else:
            frag_out.append(joined[j:end_pos])
        j = end_pos
    return "".join(frag_out)


def _scrub_core(text: str) -> str:
    return _scrub_urls_and_fragments(_scrub_auth_headers(_scrub_pem_blocks(text)))


def _multi_unquote(value: str) -> str:
    current = value
    for _ in range(MAX_UNQUOTE_PASSES):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _decoded_contains_secret(value: str) -> bool:
    if "%" not in value:
        return False
    decoded = _strip_ansi_and_controls(_multi_unquote(value))
    if decoded == value:
        return False
    return _scrub_core(decoded) != decoded


def _scrub_percent_encoded_tokens(text: str) -> str:
    if "%" not in text:
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        if text[i] in _ENCODED_SPLIT_CHARS:
            out.append(text[i])
            i += 1
            continue
        end = i
        while end < n and text[end] not in _ENCODED_SPLIT_CHARS:
            end += 1
        token = text[i:end]
        if "%" in token:
            eq_idx = token.find("=")
            if eq_idx != -1 and _decoded_contains_secret(token[eq_idx + 1 :]):
                out.append(token[: eq_idx + 1])
                out.append("<redacted>")
            elif _decoded_contains_secret(token):
                out.append("<redacted>")
            else:
                out.append(token)
        else:
            out.append(token)
        i = end
    return "".join(out)


def _sanitize_error_text(text: str) -> str:
    """Sanitize untrusted text before placing it into ``SiteMapError``."""
    safe = text.encode("utf-8", errors="replace").decode("utf-8")
    cleaned = _strip_ansi_and_controls(safe)
    cleaned = _scrub_core(cleaned)
    cleaned = _scrub_percent_encoded_tokens(cleaned)
    cleaned = cleaned.replace("\n", " ")
    if len(cleaned) > MAX_ERROR_MESSAGE_LEN:
        return cleaned[: MAX_ERROR_MESSAGE_LEN - 3] + "..."
    return cleaned


class SiteMapError(Exception):
    """Invalid or unsafe ``site-map.yml`` input."""

    def __init__(self, message: object = "") -> None:
        super().__init__(_sanitize_error_text(str(message)))


class _StrictSiteMapLoader(yaml.SafeLoader):
    """Bounded ``SafeLoader`` rejecting duplicates, bombs, bad ints, and non-finite floats."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._node_count = 0
        self._alias_count = 0
        self._depth = 0
        self._construct_count = 0
        self._node_weights: dict[int, tuple[int, int]] = {}
        self._visiting_nodes: set[int] = set()

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            self._alias_count += 1
            if self._alias_count > MAX_YAML_ALIASES:
                raise SiteMapError(f"YAML alias count exceeds maximum ({MAX_YAML_ALIASES})")
            return super().compose_node(parent, index)
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise SiteMapError(f"YAML node count exceeds maximum ({MAX_YAML_NODES})")
        self._depth += 1
        if self._depth > MAX_YAML_DEPTH:
            raise SiteMapError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})")
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def _check_node_budget(self, node: yaml.Node, *, depth: int = 0) -> tuple[int, int]:
        if depth > MAX_YAML_DEPTH:
            raise SiteMapError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})")
        node_id = id(node)
        cached = self._node_weights.get(node_id)
        if cached is not None:
            cached_weight, cached_height = cached
            if depth + cached_height > MAX_YAML_DEPTH:
                raise SiteMapError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})")
            return cached_weight, cached_height
        if node_id in self._visiting_nodes:
            raise SiteMapError("cyclic YAML alias is not allowed")
        self._visiting_nodes.add(node_id)
        try:
            weight = 1
            height = 0
            if isinstance(node, yaml.SequenceNode):
                for child in node.value:
                    child_weight, child_height = self._check_node_budget(child, depth=depth + 1)
                    weight += child_weight
                    height = max(height, child_height + 1)
                    if weight > MAX_YAML_NODES:
                        raise SiteMapError(f"YAML expanded node count exceeds maximum ({MAX_YAML_NODES})")
                    if depth + height > MAX_YAML_DEPTH:
                        raise SiteMapError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})")
            elif isinstance(node, yaml.MappingNode):
                for key_node, value_node in node.value:
                    key_weight, key_height = self._check_node_budget(key_node, depth=depth + 1)
                    weight += key_weight
                    height = max(height, key_height + 1)
                    if weight > MAX_YAML_NODES:
                        raise SiteMapError(f"YAML expanded node count exceeds maximum ({MAX_YAML_NODES})")
                    if depth + height > MAX_YAML_DEPTH:
                        raise SiteMapError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})")
                    val_weight, val_height = self._check_node_budget(value_node, depth=depth + 1)
                    weight += val_weight
                    height = max(height, val_height + 1)
                    if weight > MAX_YAML_NODES:
                        raise SiteMapError(f"YAML expanded node count exceeds maximum ({MAX_YAML_NODES})")
                    if depth + height > MAX_YAML_DEPTH:
                        raise SiteMapError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})")
            self._node_weights[node_id] = (weight, height)
            return weight, height
        finally:
            self._visiting_nodes.discard(node_id)

    def get_single_data(self) -> Any:
        node = self.get_single_node()
        if node is None:
            return None
        self._check_node_budget(node)
        return self.construct_document(node)

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        if node not in self.constructed_objects:
            self._construct_count += 1
            if self._construct_count > MAX_YAML_NODES:
                raise SiteMapError(f"YAML constructed node count exceeds maximum ({MAX_YAML_NODES})")
        return super().construct_object(node, deep=deep)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"expected a mapping node, but found {node.id}",
                node.start_mark,
            )
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise SiteMapError("YAML merge keys ('<<') are not allowed")
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in mapping
            except TypeError as exc:
                raise SiteMapError("YAML mapping key must be hashable") from exc
            if duplicate:
                raise SiteMapError(f"duplicate YAML mapping key: {key!r}")
            value = self.construct_object(value_node, deep=deep)
            mapping[key] = value
        return mapping

    def _construct_int(self, node: yaml.ScalarNode) -> int:
        if len(node.value) > MAX_YAML_INT_LITERAL_LEN:
            raise SiteMapError("YAML integer literal exceeds maximum length")
        try:
            value = yaml.SafeLoader.construct_yaml_int(self, node)
        except (ValueError, OverflowError) as exc:
            raise SiteMapError(f"invalid YAML integer: {exc}") from exc
        if type(value) is not int or value.bit_length() > MAX_YAML_INT_BITS:
            raise SiteMapError("YAML integer exceeds maximum supported magnitude")
        return value

    def _construct_float(self, node: yaml.ScalarNode) -> float:
        if len(node.value) > MAX_YAML_FLOAT_LITERAL_LEN:
            raise SiteMapError("YAML float literal exceeds maximum length")
        try:
            value = yaml.SafeLoader.construct_yaml_float(self, node)
        except (ValueError, OverflowError) as exc:
            raise SiteMapError(f"invalid YAML float: {exc}") from exc
        if type(value) is not float or not math.isfinite(value):
            raise SiteMapError("YAML non-finite float values (NaN/Inf) are not allowed")
        return value

    def _construct_str(self, node: yaml.ScalarNode) -> str:
        value = yaml.SafeLoader.construct_yaml_str(self, node)
        if type(value) is not str or not _is_valid_utf8_str(value):
            raise SiteMapError("YAML string contains invalid Unicode surrogate")
        return value


_StrictSiteMapLoader.add_constructor("tag:yaml.org,2002:int", _StrictSiteMapLoader._construct_int)
_StrictSiteMapLoader.add_constructor("tag:yaml.org,2002:float", _StrictSiteMapLoader._construct_float)
_StrictSiteMapLoader.add_constructor("tag:yaml.org,2002:str", _StrictSiteMapLoader._construct_str)


def _safe_load_site_map_yaml(text: str, *, source: Path) -> Any:
    loader = _StrictSiteMapLoader(text)
    try:
        return loader.get_single_data()
    except SiteMapError:
        raise
    except (yaml.YAMLError, RecursionError, ValueError, UnicodeError, OverflowError, TypeError) as exc:
        raise SiteMapError(f"cannot parse site map {source}: {exc}") from exc
    finally:
        loader.dispose()


def _validate_text_no_controls(text: str, *, label: str) -> None:
    if _has_control_chars(text):
        raise SiteMapError(f"{label} must not contain NUL or control characters")
    if not _is_valid_utf8_str(text):
        raise SiteMapError(f"{label} must not contain invalid Unicode surrogates")


def _expand_user_path(text: str, *, label: str) -> Path:
    if text == "~" or text.startswith("~/"):
        suffix = text[2:].lstrip("/") if text.startswith("~/") else ""
        if "HOME" in os.environ:
            home = os.environ["HOME"]
            if (
                type(home) is not str
                or not home.strip()
                or _has_control_chars(home)
                or not _is_valid_utf8_str(home)
                or home.startswith("~")
                or not os.path.isabs(home)
            ):
                raise SiteMapError(f"{label} cannot expand '~': HOME is invalid")
            return Path(home) / suffix if suffix else Path(home)
        try:
            expanded_home = str(Path("~").expanduser())
        except (RuntimeError, KeyError, OSError, ValueError) as exc:
            raise SiteMapError(f"{label} cannot expand '~': {exc}") from exc
        if (
            not expanded_home.strip()
            or _has_control_chars(expanded_home)
            or not _is_valid_utf8_str(expanded_home)
            or expanded_home.startswith("~")
            or not os.path.isabs(expanded_home)
        ):
            raise SiteMapError(f"{label} contains unexpanded tilde path")
        return Path(expanded_home) / suffix if suffix else Path(expanded_home)

    slash_idx = text.find("/")
    user_part = text if slash_idx == -1 else text[:slash_idx]
    suffix = "" if slash_idx == -1 else text[slash_idx + 1 :].lstrip("/")
    try:
        expanded_user = str(Path(user_part).expanduser())
    except (RuntimeError, KeyError, OSError, ValueError) as exc:
        raise SiteMapError(f"{label} cannot expand tilde path: {exc}") from exc
    if (
        not expanded_user.strip()
        or _has_control_chars(expanded_user)
        or not _is_valid_utf8_str(expanded_user)
        or expanded_user.startswith("~")
        or not os.path.isabs(expanded_user)
    ):
        raise SiteMapError(f"{label} contains unexpanded tilde path")
    return Path(expanded_user) / suffix if suffix else Path(expanded_user)


def _validate_path_arg(value: Any, *, label: str, allow_empty: bool = False) -> Path | None:
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError) as exc:
        raise SiteMapError(f"{label} must be a valid path") from exc
    if type(raw) is not str:
        raise SiteMapError(f"{label} must be a string path")
    _validate_text_no_controls(raw, label=label)
    if not raw.strip():
        if allow_empty:
            return None
        raise SiteMapError(f"{label} must be a non-empty path")
    if raw.startswith("~"):
        return _expand_user_path(raw, label=label)
    return Path(raw)


def _resolve_path(path: Path, *, label: str) -> Path:
    try:
        return path.resolve()
    except (RuntimeError, OSError, ValueError) as exc:
        raise SiteMapError(f"cannot resolve {label} {path}: {exc}") from exc


def _open_macos_private_dir(root_fd: int, part: str, dir_flags: int, source: Path) -> int:
    link_stat = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(link_stat.st_mode) or link_stat.st_uid != 0:
        raise SiteMapError(f"site map path traverses unsafe symlink: {source}")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise SiteMapError(f"site map path traverses unexpected symlink: {source}")
    priv_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        priv_stat = os.fstat(priv_fd)
        if (
            not stat.S_ISDIR(priv_stat.st_mode)
            or priv_stat.st_uid != 0
            or ((priv_stat.st_mode & 0o022) != 0 and not (priv_stat.st_mode & stat.S_ISVTX))
        ):
            raise SiteMapError(f"site map path traverses unsafe /private directory: {source}")
        next_fd = os.open(part, dir_flags, dir_fd=priv_fd)
        try:
            next_stat = os.fstat(next_fd)
            if (
                not stat.S_ISDIR(next_stat.st_mode)
                or next_stat.st_uid != 0
                or ((next_stat.st_mode & 0o022) != 0 and not (next_stat.st_mode & stat.S_ISVTX))
            ):
                raise SiteMapError(f"site map path traverses unsafe /private/{part} directory: {source}")
            return next_fd
        except BaseException:
            os.close(next_fd)
            raise
    finally:
        os.close(priv_fd)


def _read_bounded_regular_file(source: Path, *, missing_ok: bool) -> tuple[str, Path] | None:
    """Read ``source`` strictly via ``dir_fd`` traversal without following symlinks."""
    raw_source = os.fspath(source)
    if not raw_source or raw_source.endswith("/") or not os.path.isabs(raw_source):
        raise SiteMapError(f"site map does not exist or is not a regular file: {source}")
    raw_segments = raw_source.split("/")[1:]
    if not raw_segments or raw_segments[-1] in ("", ".", ".."):
        raise SiteMapError(f"site map does not exist or is not a regular file: {source}")
    leaf = raw_segments[-1]
    dir_parts = [part for part in raw_segments[:-1] if part and part != "."]

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    canonical_parts: list[str] = []

    try:
        dir_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        raise SiteMapError(f"cannot open root directory for site map {source}: {exc}") from exc

    file_fd = -1
    try:
        root_stat = os.fstat(dir_fd)
        if not stat.S_ISDIR(root_stat.st_mode):
            raise SiteMapError(f"cannot open root directory for site map {source}")
        for idx, part in enumerate(dir_parts):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            except OSError as exc:
                if missing_ok and exc.errno in (errno.ENOENT, errno.ENOTDIR):
                    return None
                if (
                    sys.platform == "darwin"
                    and idx == 0
                    and exc.errno == errno.ELOOP
                    and part in _MACOS_PRIVATE_ROOT_LINKS
                ):
                    next_fd = _open_macos_private_dir(dir_fd, part, dir_flags, source)
                    canonical_parts = ["private", part]
                else:
                    raise SiteMapError(f"cannot access site map {source}: {exc}") from exc
            else:
                try:
                    next_stat = os.fstat(next_fd)
                    if not stat.S_ISDIR(next_stat.st_mode):
                        raise SiteMapError(f"site map parent is not a directory: {source}")
                except BaseException:
                    os.close(next_fd)
                    raise
                if part == "..":
                    if canonical_parts:
                        canonical_parts.pop()
                else:
                    canonical_parts.append(part)
            os.close(dir_fd)
            dir_fd = next_fd

        try:
            file_fd = os.open(leaf, file_flags, dir_fd=dir_fd)
        except OSError as exc:
            if missing_ok and exc.errno in (errno.ENOENT, errno.ENOTDIR):
                return None
            raise SiteMapError(f"cannot open site map {source}: {exc}") from exc
    except SiteMapError:
        raise
    except OSError as exc:
        raise SiteMapError(f"cannot read site map {source}: {exc}") from exc
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)

    try:
        file_stat = os.fstat(file_fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise SiteMapError(f"site map does not exist or is not a regular file: {source}")
        if file_stat.st_size > MAX_SITE_MAP_BYTES:
            raise SiteMapError(f"site map exceeds maximum size ({MAX_SITE_MAP_BYTES} bytes): {source}")
        chunks: list[bytes] = []
        total = 0
        limit = MAX_SITE_MAP_BYTES + 1
        while total < limit:
            chunk = os.read(file_fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_SITE_MAP_BYTES:
                raise SiteMapError(f"site map exceeds maximum size ({MAX_SITE_MAP_BYTES} bytes): {source}")
    except SiteMapError:
        raise
    except OSError as exc:
        raise SiteMapError(f"cannot read site map {source}: {exc}") from exc
    finally:
        os.close(file_fd)

    raw_bytes = b"".join(chunks)
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SiteMapError(f"site map is not valid UTF-8 ({source}): {exc}") from exc
    canonical_parts.append(leaf)
    return text, Path("/" + "/".join(canonical_parts))


def is_physically_within(path: Path, root: Path) -> bool:
    """True if ``path`` shares on-disk identity with ``root`` or a descendant of it.

    Case-insensitive filesystems (default macOS APFS) can make a path that
    differs from ``root`` only in letter case resolve to the exact same
    physical directory without ever failing a string-based ``relative_to()``
    check, so this compares inode identity (``os.path.samestat``) for every
    existing ancestor of ``path`` instead of trusting path text alone.
    """
    path_obj = _validate_path_arg(path, label="path")
    root_obj = _validate_path_arg(root, label="root")
    if path_obj is None or root_obj is None:  # pragma: no cover - guarded by allow_empty=False
        raise SiteMapError("path and root must be non-empty paths")
    try:
        root_stat = os.stat(root_obj)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (RuntimeError, OSError) as exc:
        raise SiteMapError(f"cannot stat root path {root_obj}: {exc}") from exc
    for candidate in (path_obj, *path_obj.parents):
        try:
            candidate_stat = os.stat(candidate)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (RuntimeError, OSError) as exc:
            raise SiteMapError(f"cannot stat path {candidate}: {exc}") from exc
        if os.path.samestat(candidate_stat, root_stat):
            return True
    return False


@dataclass(frozen=True)
class ServerAppMap:
    """Validated Phase D serverapp mapping (not acted on in C4)."""

    config: Path | None = None
    fragment_dir: Path | None = None
    mode: str | None = None


@dataclass(frozen=True)
class SiteMap:
    """Resolved Site Contract v1 mapping for one site directory."""

    site_dir: Path
    source: Path | None
    paths: dict[str, Path]
    serverapps: dict[str, ServerAppMap] = field(default_factory=dict)

    def path(self, key: str) -> Path:
        return self.paths[key]

    def relative_path(self, key: str) -> str:
        return self.path(key).relative_to(self.site_dir).as_posix()


def _unknown_keys(raw: dict[Any, Any], allowed: frozenset[str], location: str) -> None:
    unknown: list[str] = []
    for key in raw:
        if type(key) is not str:
            raise SiteMapError(f"{location} keys must be strings (got {type(key).__name__})")
        if _has_control_chars(key) or not _is_valid_utf8_str(key):
            raise SiteMapError(f"{location} key contains invalid control character or surrogate")
        if key not in allowed:
            unknown.append(_sanitize_error_text(key))
    if unknown:
        unknown.sort()
        raise SiteMapError(f"unknown {location} key(s): {', '.join(unknown)}")


def _resolve_contract_path(*, key: str, value: Any, site_dir: Path, product_root: Path) -> Path:
    if type(value) is not str:
        raise SiteMapError(f"paths.{key} must be a non-empty path string")
    _validate_text_no_controls(value, label=f"paths.{key}")
    stripped = value.strip()
    if not stripped:
        raise SiteMapError(f"paths.{key} must be a non-empty path string")
    candidate = _expand_user_path(stripped, label=f"paths.{key}") if stripped.startswith("~") else Path(stripped)
    if not candidate.is_absolute():
        candidate = site_dir / candidate
    resolved = _resolve_path(candidate, label=f"paths.{key}")
    try:
        resolved.relative_to(site_dir)
    except ValueError as exc:
        raise SiteMapError(
            f"paths.{key} escapes the site directory {site_dir}: {value!r} resolves to {resolved}"
        ) from exc
    generated_root = _resolve_path(site_dir / "generated" / PRODUCT, label=f"generated/{PRODUCT}")
    escapes_generated = True
    try:
        resolved.relative_to(generated_root)
    except ValueError:
        escapes_generated = is_physically_within(resolved, generated_root)
    if escapes_generated:
        raise SiteMapError(f"paths.{key} resolves inside site-sync's owned generated/{PRODUCT}/ area: {resolved}")
    nested_in_product = True
    try:
        resolved.relative_to(product_root)
    except ValueError:
        nested_in_product = is_physically_within(resolved, product_root)
    if nested_in_product:
        raise SiteMapError(
            f"paths.{key} resolves inside the public product checkout {product_root} (ADR 005): {resolved}"
        )
    return resolved


def _resolve_serverapp_path(*, app: str, key: str, value: Any, site_dir: Path, product_root: Path) -> Path:
    if type(value) is not str:
        raise SiteMapError(f"serverapps.{app}.{key} must be a non-empty path string")
    _validate_text_no_controls(value, label=f"serverapps.{app}.{key}")
    stripped = value.strip()
    if not stripped:
        raise SiteMapError(f"serverapps.{app}.{key} must be a non-empty path string")
    candidate = (
        _expand_user_path(stripped, label=f"serverapps.{app}.{key}") if stripped.startswith("~") else Path(stripped)
    )
    if not candidate.is_absolute():
        candidate = site_dir / candidate
    resolved = _resolve_path(candidate, label=f"serverapps.{app}.{key}")
    nested_in_product = True
    try:
        resolved.relative_to(product_root)
    except ValueError:
        nested_in_product = is_physically_within(resolved, product_root)
    if not nested_in_product:
        return resolved
    raise SiteMapError(
        f"serverapps.{app}.{key} resolves inside the public product checkout {product_root} (ADR 005): {resolved}"
    )


def _parse_serverapps(
    raw: Any,
    *,
    site_dir: Path,
    product_root: Path,
) -> dict[str, ServerAppMap]:
    if raw is None:
        return {}
    if type(raw) is not dict:
        raise SiteMapError("serverapps must be a mapping")
    _unknown_keys(raw, ALLOWED_SERVERAPPS, "serverapps")
    parsed: dict[str, ServerAppMap] = {}
    for app, app_raw in raw.items():
        if type(app_raw) is not dict:
            raise SiteMapError(f"serverapps.{app} must be a mapping")
        _unknown_keys(app_raw, ALLOWED_SERVERAPP_KEYS, f"serverapps.{app}")
        config = None
        fragment_dir = None
        mode = app_raw.get("mode")
        if "config" in app_raw:
            config = _resolve_serverapp_path(
                app=app,
                key="config",
                value=app_raw["config"],
                site_dir=site_dir,
                product_root=product_root,
            )
        if "fragment_dir" in app_raw:
            fragment_dir = _resolve_serverapp_path(
                app=app,
                key="fragment_dir",
                value=app_raw["fragment_dir"],
                site_dir=site_dir,
                product_root=product_root,
            )
        if mode is not None:
            # YAML 1.1 loads bare `off`/`on` as booleans; accept that spelling.
            if mode is False:
                mode = "off"
            elif mode is True:
                raise SiteMapError(
                    f"serverapps.{app}.mode: bare YAML true/on is ambiguous; use quoted 'own', 'inject', or 'off'"
                )
            if type(mode) is not str:
                allowed = ", ".join(sorted(ALLOWED_SERVERAPP_MODES))
                raise SiteMapError(f"serverapps.{app}.mode must be one of: {allowed}; got {mode!r}")
            _validate_text_no_controls(mode, label=f"serverapps.{app}.mode")
            if mode not in ALLOWED_SERVERAPP_MODES:
                allowed = ", ".join(sorted(ALLOWED_SERVERAPP_MODES))
                raise SiteMapError(f"serverapps.{app}.mode must be one of: {allowed}; got {mode!r}")
        parsed[app] = ServerAppMap(config=config, fragment_dir=fragment_dir, mode=mode)
    return parsed


def load_site_map(
    *,
    site_dir: Path,
    product_root: Path,
    map_path: str | Path | None = None,
) -> SiteMap:
    """Load an explicit map or auto-discover ``site-map.yml`` at the site root."""
    site_arg = _validate_path_arg(site_dir, label="site_dir")
    product_arg = _validate_path_arg(product_root, label="product_root")
    if site_arg is None or product_arg is None:  # pragma: no cover - guarded by allow_empty=False
        raise SiteMapError("site_dir and product_root must be non-empty paths")
    site = _resolve_path(site_arg, label="site_dir")
    product = _resolve_path(product_arg, label="product_root")

    map_arg: Path | None = None
    if map_path is not None:
        try:
            raw_map_text = os.fspath(map_path)
        except (TypeError, ValueError) as exc:
            raise SiteMapError("map_path must be a valid path") from exc
        if type(raw_map_text) is not str:
            raise SiteMapError("map_path must be a string path")
        _validate_text_no_controls(raw_map_text, label="map_path")
        if raw_map_text.strip():
            if raw_map_text.endswith("/"):
                raise SiteMapError(f"site map does not exist or is not a regular file: {raw_map_text}")
            raw_leaf = raw_map_text.rsplit("/", 1)[-1]
            if raw_leaf in ("", ".", ".."):
                raise SiteMapError(f"site map does not exist or is not a regular file: {raw_map_text}")
            map_arg = (
                _expand_user_path(raw_map_text, label="map_path")
                if raw_map_text.startswith("~")
                else Path(raw_map_text)
            )

    loaded: tuple[str, Path] | None
    if map_arg is not None:
        if not map_arg.is_absolute():
            try:
                cwd = Path.cwd()
            except (OSError, RuntimeError) as exc:
                raise SiteMapError(f"cannot determine current working directory: {exc}") from exc
            source_candidate = cwd / map_arg
        else:
            source_candidate = map_arg
        loaded = _read_bounded_regular_file(source_candidate, missing_ok=False)
    else:
        loaded = _read_bounded_regular_file(site / MAP_FILENAME, missing_ok=True)

    defaults = {
        key: _resolve_contract_path(
            key=key,
            value=value,
            site_dir=site,
            product_root=product,
        )
        for key, value in DEFAULT_PATHS.items()
    }
    if loaded is None:
        return SiteMap(site_dir=site, source=None, paths=defaults)

    raw_text, source = loaded
    raw = _safe_load_site_map_yaml(raw_text, source=source)
    if type(raw) is not dict:
        raise SiteMapError(f"site map root must be a mapping: {source}")
    _unknown_keys(raw, ALLOWED_TOP_LEVEL_KEYS, "top-level")
    version = raw.get("contract_version")
    if type(version) is not int or version != 1:
        raise SiteMapError(f"contract_version must be integer 1 (got {version!r}): {source}")

    paths_raw = raw.get("paths", {})
    if paths_raw is None:
        paths_raw = {}
    if type(paths_raw) is not dict:
        raise SiteMapError("paths must be a mapping")
    _unknown_keys(paths_raw, ALLOWED_PATH_KEYS, "paths")
    paths = dict(defaults)
    for key, value in paths_raw.items():
        paths[key] = _resolve_contract_path(
            key=key,
            value=value,
            site_dir=site,
            product_root=product,
        )
    duplicates: dict[Path, list[str]] = {}
    for key, value in paths.items():
        duplicates.setdefault(value, []).append(key)
    collisions = [keys for keys in duplicates.values() if len(keys) > 1]
    if collisions:
        names = "; ".join(", ".join(keys) for keys in collisions)
        raise SiteMapError(f"contract paths must resolve to distinct files; collision: {names}")

    serverapps = _parse_serverapps(
        raw.get("serverapps"),
        site_dir=site,
        product_root=product,
    )
    return SiteMap(site_dir=site, source=source, paths=paths, serverapps=serverapps)
