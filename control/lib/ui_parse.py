#!/usr/bin/env python3
"""Pure uiautomator XML helpers (Mac + Termux).

No adb / SSH — unit-tested. Imported by control/lib/stayturgid_device.py
(compat re-export) and on-device screen-control scripts.

All parsing functions use bounded, single-pass O(N) scanning with no
third-party dependencies (Python stdlib plus sibling ``diag_redact``) and
fail closed by returning ``None`` on invalid, oversized, malformed, or unsafe
inputs so callers never tap stale or ambiguous coordinates.
"""

from __future__ import annotations

import math
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .diag_redact import REDACTED as REDACTED
    from .diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
else:
    try:
        from .diag_redact import REDACTED as REDACTED
        from .diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
    except ImportError:
        from diag_redact import REDACTED as REDACTED
        from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

MAX_XML_CHARS = 4 * 1024 * 1024
MAX_XML_BYTES = 4 * 1024 * 1024
MAX_LABEL_CHARS = 4096
MAX_NODES = 10_000
MAX_TOTAL_TAGS = 25_000
MAX_NODE_CHARS = 65_536
MAX_ATTRS_PER_NODE = 128
MAX_COORD_DIGITS = 10
MAX_COORD_VALUE = 1_000_000
MAX_DIAGNOSTIC_CHARS = 200

_BOUNDS_MIN_LEN = 10  # "[0,0][0,0]"
_BOUNDS_MAX_LEN = 4 * MAX_COORD_DIGITS + 6
_SWITCH_CLASS = "android.widget.Switch"
_NEAR_SWITCH_MAX_DY = 120
_LEGACY_SWITCH_WINDOW = 1200

_RELEVANT_ATTRS = frozenset(
    {
        "class",
        "text",
        "content-desc",
        "resource-id",
        "checked",
        "bounds",
    }
)

# All regexes below are anchored or use disjoint character classes to stay O(N).
_BOUNDS_RE = re.compile(
    r"\A\[([0-9]{1,10}),([0-9]{1,10})\]\[([0-9]{1,10}),([0-9]{1,10})\]\Z",
    re.ASCII,
)
_ATTR_RE = re.compile(
    r'([ \t\r\n]+)([A-Za-z_:][A-Za-z0-9_.:-]*)[ \t\r\n]*=[ \t\r\n]*(?:"([^"]*)"|\'([^\']*)\')',
    re.ASCII,
)


def _sanitize_diagnostic(value: object, *, max_len: int = MAX_DIAGNOSTIC_CHARS) -> str:
    """Return a bounded, single-line safe string for diagnostics/errors.

    Enforces exact primitive types without invoking arbitrary ``__str__``
    methods, then delegates ANSI/control/BiDi/surrogate stripping and secret
    redaction to ``control/lib/diag_redact.py``. Never used on UI matching
    inputs.
    """
    if type(max_len) is not int or max_len < 0:
        max_len = MAX_DIAGNOSTIC_CHARS
    if max_len == 0 or value is None:
        return ""
    if type(value) is bool:
        text = "true" if value else "false"
    elif type(value) is int:
        try:
            text = str(value)
        except (OverflowError, ValueError, TypeError):
            return "<int>"
    elif type(value) is float:
        try:
            text = str(value) if math.isfinite(value) else "<float>"
        except (OverflowError, ValueError, TypeError):
            return "<float>"
    elif type(value) is str:
        text = value
    else:
        return f"<{type(value).__name__}>"
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _validate_xml(xml: object) -> str | None:
    if type(xml) is not str or not xml:
        return None
    if len(xml) > MAX_XML_CHARS:
        return None
    if "\x00" in xml:
        return None
    if not xml.isascii():
        try:
            encoded = xml.encode("utf-8")
        except UnicodeEncodeError:
            return None
        if len(encoded) > MAX_XML_BYTES:
            return None
    return xml


def _validate_target(value: object) -> str | None:
    if type(value) is not str or not value:
        return None
    if len(value) > MAX_LABEL_CHARS:
        return None
    if "\x00" in value:
        return None
    if not value.isascii():
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return value


def _parse_bounds(value: object) -> tuple[int, int, int, int] | None:
    if type(value) is not str:
        return None
    if len(value) < _BOUNDS_MIN_LEN or len(value) > _BOUNDS_MAX_LEN:
        return None
    match = _BOUNDS_RE.match(value)
    if match is None:
        return None
    try:
        x1 = int(match.group(1))
        y1 = int(match.group(2))
        x2 = int(match.group(3))
        y2 = int(match.group(4))
    except (OverflowError, ValueError, TypeError):
        return None
    if x2 < x1 or y2 < y1:
        return None
    if x2 > MAX_COORD_VALUE or y2 > MAX_COORD_VALUE:
        return None
    return (x1, y1, x2, y2)


def _bounds_center(value: object) -> tuple[int, int] | None:
    coords = _parse_bounds(value)
    if coords is None:
        return None
    x1, y1, x2, y2 = coords
    return ((x1 + x2) // 2, (y1 + y2) // 2)


def _parse_node_attrs(tag_inner: str) -> dict[str, str] | None:
    if type(tag_inner) is not str or len(tag_inner) > MAX_NODE_CHARS:
        return None
    attrs: dict[str, str] = {}
    seen: set[str] = set()
    pos = 0
    end = len(tag_inner)
    attr_count = 0
    while pos < end:
        match = _ATTR_RE.match(tag_inner, pos)
        if match is None:
            tail = tag_inner[pos:].strip(" \t\r\n")
            return attrs if tail in ("", "/") else None
        attr_count += 1
        if attr_count > MAX_ATTRS_PER_NODE:
            return None
        name = match.group(2)
        if name in seen:
            return None
        seen.add(name)
        if name in _RELEVANT_ATTRS:
            val = match.group(3)
            if val is None:
                val = match.group(4)
            attrs[name] = val
        pos = match.end()
    return attrs


def _switch_from_attrs(attrs: dict[str, str]) -> tuple[bool, int, int] | None:
    checked = attrs.get("checked")
    if checked not in ("true", "false"):
        return None
    center = _bounds_center(attrs.get("bounds"))
    if center is None:
        return None
    return (checked == "true", center[0], center[1])


def _is_forbidden_declaration(xml: str, pos: int) -> bool:
    head = xml[pos + 2 : pos + 10].upper()
    return head.startswith("DOCTYPE") or head.startswith("ENTITY")


def _scan_xml_nodes(xml: str) -> list[tuple[int, dict[str, str]]] | None:
    """Single-pass O(N) XML scanner rejecting forbidden declarations and caps.

    Skips comments, CDATA, processing instructions, and quoted attribute
    values before checking for ``<!DOCTYPE`` / ``<!ENTITY``, avoiding false
    positives while still scanning the entire input to EOF before returning.
    Fails closed on malformed unclosed tags and enforces MAX_NODES and
    MAX_TOTAL_TAGS. Returns ``(offset, attrs)`` pairs for ``<node ...>`` tags.
    """
    n = len(xml)
    pos = 0
    node_count = 0
    tag_count = 0
    nodes: list[tuple[int, dict[str, str]]] = []
    find = xml.find
    count = xml.count
    startswith = xml.startswith

    while pos < n:
        lt = find("<", pos)
        if lt == -1:
            break
        if lt + 1 >= n:
            return None
        nxt = xml[lt + 1]
        if nxt == "!":
            if startswith("<!--", lt):
                end = find("-->", lt + 4)
                if end == -1:
                    return None
                pos = end + 3
                continue
            if startswith("<![CDATA[", lt):
                end = find("]]>", lt + 9)
                if end == -1:
                    return None
                pos = end + 3
                continue
            if _is_forbidden_declaration(xml, lt):
                return None
            pos = lt + 2
            continue
        if nxt == "?":
            end = find("?>", lt + 2)
            if end == -1:
                return None
            pos = end + 2
            continue
        if nxt == "/":
            gt = find(">", lt + 2)
            if gt == -1 or find("<", lt + 2, gt) != -1:
                return None
            pos = gt + 1
            continue
        if not (nxt.isascii() and (nxt.isalpha() or nxt in "_:")):
            return None

        tag_count += 1
        if tag_count > MAX_TOTAL_TAGS:
            return None
        is_node = startswith("<node", lt) and (lt + 5 < n and xml[lt + 5] in " \t\r\n/>")
        name_end = lt + 5
        cursor = name_end if is_node else lt + 2
        if is_node:
            node_count += 1
            if node_count > MAX_NODES:
                return None

        gt = find(">", cursor)
        if gt == -1:
            return None
        if is_node and gt - name_end > MAX_NODE_CHARS:
            return None

        next_lt = find("<", cursor, gt)
        next_dq = find('"', cursor, gt)
        next_sq = find("'", cursor, gt)
        if next_lt == -1 and (
            (next_dq == -1 and next_sq == -1)
            or (next_sq == -1 and (count('"', cursor, gt) & 1) == 0)
            or (next_dq == -1 and (count("'", cursor, gt) & 1) == 0)
        ):
            tag_end = gt
        else:
            tag_end = -1
            while cursor < n:
                if next_dq != -1 and (next_sq == -1 or next_dq < next_sq):
                    q_at = next_dq
                    q_ch = '"'
                    other_q = "'"
                    next_other = next_sq
                else:
                    q_at = next_sq
                    q_ch = "'"
                    other_q = '"'
                    next_other = next_dq
                if next_lt != -1 and (q_at == -1 or next_lt < q_at):
                    return None
                if q_at == -1:
                    tag_end = gt
                    break
                # Between cursor and stop there is no '<' and no other_q, so for wide spans
                # parity of q_ch determines whether stop lies inside a q_ch-quoted value.
                stop = gt
                if next_other != -1 and next_other < stop:
                    stop = next_other
                if next_lt != -1 and next_lt < stop:
                    stop = next_lt
                if stop - cursor > 32:
                    if (count(q_ch, cursor, stop) & 1) == 0:
                        if stop == gt:
                            tag_end = gt
                            break
                        if stop == next_lt:
                            return None
                        q_end = find(other_q, stop + 1)
                    else:
                        q_end = find(q_ch, stop + 1)
                else:
                    q_end = find(q_ch, q_at + 1)
                if q_end == -1:
                    return None
                cursor = q_end + 1
                if cursor > gt:
                    gt = find(">", cursor)
                    if gt == -1:
                        return None
                    if is_node and gt - name_end > MAX_NODE_CHARS:
                        return None
                    next_lt = find("<", cursor, gt)
                    next_dq = find('"', cursor, gt)
                    next_sq = find("'", cursor, gt)
                else:
                    if next_lt != -1 and next_lt < cursor:
                        next_lt = find("<", cursor, gt)
                    if next_dq != -1 and next_dq < cursor:
                        next_dq = find('"', cursor, gt)
                    if next_sq != -1 and next_sq < cursor:
                        next_sq = find("'", cursor, gt)
            if tag_end == -1:
                return None
            if is_node and tag_end - name_end > MAX_NODE_CHARS:
                return None

        pos = tag_end + 1
        if not is_node:
            continue
        attrs = _parse_node_attrs(xml[name_end:tag_end])
        if attrs is None:
            return None
        nodes.append((lt, attrs))

    return nodes


def _parse_switch_attrs(node: str) -> tuple[bool, int, int] | None:
    """Parse checked + bounds from a single <node ...> string (any attr order)."""
    valid = _validate_xml(node)
    if valid is None:
        return None
    nodes = _scan_xml_nodes(valid)
    if not nodes or len(nodes) != 1:
        return None
    return _switch_from_attrs(nodes[0][1])


def _find_attr_center(xml: str, attr_name: str, target: str) -> tuple[int, int] | None:
    valid_xml = _validate_xml(xml)
    valid_target = _validate_target(target)
    if valid_xml is None or valid_target is None:
        return None
    nodes = _scan_xml_nodes(valid_xml)
    if nodes is None:
        return None
    for _offset, attrs in nodes:
        if attrs.get(attr_name) != valid_target:
            continue
        center = _bounds_center(attrs.get("bounds"))
        if center is not None:
            return center
    return None


def parse_switch(xml: str, label: str) -> tuple[bool, int, int] | None:
    """From a uiautomator XML dump, find the Switch for <label>.

    Order:
      1. Switch node that itself has text=/content-desc= equal to label
      2. Switch whose Y center is nearest the label TextView (settings drawer
         dumps Switch *before* the label text — string-order search fails)
      3. First Switch after the label node (legacy Obtainium-style layout)
      4. Last Switch before the label node within a short window
    """
    valid_xml = _validate_xml(xml)
    valid_label = _validate_target(label)
    if valid_xml is None or valid_label is None:
        return None
    nodes = _scan_xml_nodes(valid_xml)
    if nodes is None:
        return None

    same_text_switch: tuple[bool, int, int] | None = None
    same_desc_switch: tuple[bool, int, int] | None = None
    label_text_y: int | None = None
    label_desc_y: int | None = None
    label_pos: int | None = None
    switches: list[tuple[int, tuple[bool, int, int]]] = []

    for offset, attrs in nodes:
        text_match = attrs.get("text") == valid_label
        desc_match = attrs.get("content-desc") == valid_label
        if (text_match or desc_match) and label_pos is None:
            label_pos = offset

        if text_match and label_text_y is None:
            center = _bounds_center(attrs.get("bounds"))
            if center is not None:
                label_text_y = center[1]
        if desc_match and label_desc_y is None:
            center = _bounds_center(attrs.get("bounds"))
            if center is not None:
                label_desc_y = center[1]

        if attrs.get("class") != _SWITCH_CLASS:
            continue
        parsed = _switch_from_attrs(attrs)
        if parsed is None:
            continue
        switches.append((offset, parsed))
        if text_match and same_text_switch is None:
            same_text_switch = parsed
        if desc_match and same_desc_switch is None:
            same_desc_switch = parsed

    if same_text_switch is not None:
        return same_text_switch
    if same_desc_switch is not None:
        return same_desc_switch

    label_y = label_text_y if label_text_y is not None else label_desc_y
    if label_y is not None and switches:
        best_dy: int | None = None
        best_switch: tuple[bool, int, int] | None = None
        for _offset, parsed in switches:
            try:
                dy = abs(parsed[2] - label_y)
                within = dy <= _NEAR_SWITCH_MAX_DY
            except (OverflowError, ValueError, TypeError):
                continue
            if not within:
                continue
            if best_dy is None or dy < best_dy:
                best_dy = dy
                best_switch = parsed
        if best_switch is not None:
            return best_switch

    if label_pos is None or not switches:
        return None

    window_start = max(0, label_pos - _LEGACY_SWITCH_WINDOW)
    last_before: tuple[bool, int, int] | None = None
    for offset, parsed in switches:
        if offset >= label_pos:
            return parsed
        if offset >= window_start:
            last_before = parsed
    return last_before


def parse_button_center(xml: str, resource_id: str) -> tuple[int, int] | None:
    """Center (cx, cy) of the node with the given resource-id, or None."""
    return _find_attr_center(xml, "resource-id", resource_id)


def parse_text_center(xml: str, text: str) -> tuple[int, int] | None:
    """Center of a node whose text= attribute equals text (exact match)."""
    return _find_attr_center(xml, "text", text)


def parse_content_desc_center(xml: str, desc: str) -> tuple[int, int] | None:
    """Center of a node whose content-desc equals desc (exact match)."""
    return _find_attr_center(xml, "content-desc", desc)
