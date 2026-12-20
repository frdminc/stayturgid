"""Static policy checks for XML plist snippets in docs/adding-a-launchd-service.md (#321)."""

from __future__ import annotations

import plistlib
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GUIDE_PATH = REPO_ROOT / "docs" / "adding-a-launchd-service.md"

XML_BLOCK_RE = re.compile(r"^```xml[ \t]*\r?\n(.*?)^```[ \t]*$", re.DOTALL | re.MULTILINE)
BARE_KEEPALIVE_TRUE_RE = re.compile(r"<key>\s*KeepAlive\s*</key>\s*<true\s*/>")
MIN_THROTTLE_INTERVAL = 10


def extract_xml_blocks(markdown: str) -> list[str]:
    """Return the bodies of all fenced ``xml`` code blocks in *markdown*."""
    return [match.group(1) for match in XML_BLOCK_RE.finditer(markdown)]


def parse_plist_snippet(xml_body: str) -> dict[str, Any]:
    """Parse a full ``<plist>`` document or partial plist key/value snippet."""
    if "<plist" in xml_body:
        payload = xml_body
    else:
        payload = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0">\n'
            "<dict>\n"
            f"{xml_body}\n"
            "</dict>\n"
            "</plist>\n"
        )
    parsed = plistlib.loads(payload.encode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected plist root dict, got {type(parsed).__name__}")
    return parsed


def validate_keepalive_policy(plist_data: dict[str, Any]) -> list[str]:
    """Validate that a parsed KeepAlive plist dict uses conditional restart and throttling."""
    errors: list[str] = []

    if "KeepAlive" not in plist_data:
        errors.append("missing KeepAlive key")
    else:
        keep_alive = plist_data["KeepAlive"]
        if isinstance(keep_alive, bool):
            errors.append(f"KeepAlive must be a dict with SuccessfulExit: false, got bool {keep_alive!r}")
        elif not isinstance(keep_alive, dict):
            errors.append(f"KeepAlive must be a dict, got {type(keep_alive).__name__}")
        elif list(keep_alive.keys()) != ["SuccessfulExit"] or keep_alive.get("SuccessfulExit") is not False:
            errors.append(f"KeepAlive must be {{'SuccessfulExit': False}}, got {keep_alive!r}")

    if "ThrottleInterval" not in plist_data:
        errors.append("missing ThrottleInterval key")
    else:
        throttle = plist_data["ThrottleInterval"]
        if isinstance(throttle, bool) or not isinstance(throttle, int):
            errors.append(f"ThrottleInterval must be an integer, got {type(throttle).__name__} {throttle!r}")
        elif throttle < MIN_THROTTLE_INTERVAL:
            errors.append(f"ThrottleInterval must be >= {MIN_THROTTLE_INTERVAL}, got {throttle}")

    return errors


def test_guide_has_no_bare_keepalive_true() -> None:
    text = GUIDE_PATH.read_text(encoding="utf-8")
    assert BARE_KEEPALIVE_TRUE_RE.search(text) is None
    assert "KeepAlive: true" not in text


def test_guide_table_documents_conditional_keepalive() -> None:
    text = GUIDE_PATH.read_text(encoding="utf-8")
    assert "KeepAlive: {SuccessfulExit: false}" in text


def test_guide_xml_blocks_parse_and_satisfy_keepalive_policy() -> None:
    text = GUIDE_PATH.read_text(encoding="utf-8")
    blocks = extract_xml_blocks(text)
    assert len(blocks) >= 4, f"Expected at least 4 XML blocks in {GUIDE_PATH}, found {len(blocks)}"

    keepalive_dicts: list[dict[str, Any]] = []
    for block in blocks:
        parsed = parse_plist_snippet(block)
        if "KeepAlive" in parsed:
            keepalive_dicts.append(parsed)

    assert len(keepalive_dicts) == 1, f"Expected exactly 1 KeepAlive snippet, found {len(keepalive_dicts)}"
    assert validate_keepalive_policy(keepalive_dicts[0]) == []


def test_parse_plist_snippet_handles_full_plist_document() -> None:
    full_plist = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        "  <key>KeepAlive</key>\n"
        "  <dict>\n"
        "    <key>SuccessfulExit</key>\n"
        "    <false/>\n"
        "  </dict>\n"
        "  <key>ThrottleInterval</key><integer>10</integer>\n"
        "</dict>\n"
        "</plist>\n"
    )
    parsed = parse_plist_snippet(full_plist)
    assert validate_keepalive_policy(parsed) == []


@pytest.mark.parametrize("throttle", [10, 30])
def test_validate_keepalive_snippet_positive(throttle: int) -> None:
    snippet = (
        "<key>RunAtLoad</key><true/>\n"
        "<key>KeepAlive</key>\n"
        "<dict>\n"
        "    <key>SuccessfulExit</key>\n"
        "    <false/>\n"
        "</dict>\n"
        f"<key>ThrottleInterval</key><integer>{throttle}</integer>\n"
    )
    assert validate_keepalive_policy(parse_plist_snippet(snippet)) == []


@pytest.mark.parametrize(
    ("snippet", "expected_fragment"),
    [
        (
            "<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>30</integer>\n",
            "bool True",
        ),
        (
            "<key>KeepAlive</key><false/>\n<key>ThrottleInterval</key><integer>30</integer>\n",
            "bool False",
        ),
        (
            "<key>KeepAlive</key><dict><key>SuccessfulExit</key><true/></dict>\n"
            "<key>ThrottleInterval</key><integer>30</integer>\n",
            "SuccessfulExit",
        ),
        (
            "<key>KeepAlive</key><dict><key>SuccessfulExit</key><integer>0</integer></dict>\n"
            "<key>ThrottleInterval</key><integer>30</integer>\n",
            "SuccessfulExit",
        ),
        (
            "<key>KeepAlive</key><dict/>\n<key>ThrottleInterval</key><integer>30</integer>\n",
            "SuccessfulExit",
        ),
        (
            "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/>"
            "<key>NetworkState</key><true/></dict>\n"
            "<key>ThrottleInterval</key><integer>30</integer>\n",
            "SuccessfulExit",
        ),
        (
            "<key>RunAtLoad</key><true/>\n<key>ThrottleInterval</key><integer>30</integer>\n",
            "missing KeepAlive",
        ),
        (
            "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n",
            "missing ThrottleInterval",
        ),
        (
            "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n"
            "<key>ThrottleInterval</key><integer>9</integer>\n",
            ">= 10",
        ),
        (
            "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ThrottleInterval</key><true/>\n",
            "must be an integer",
        ),
        (
            "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n"
            "<key>ThrottleInterval</key><string>30</string>\n",
            "must be an integer",
        ),
    ],
)
def test_validate_keepalive_snippet_negative(snippet: str, expected_fragment: str) -> None:
    errors = validate_keepalive_policy(parse_plist_snippet(snippet))
    assert any(expected_fragment in error for error in errors), f"Expected {expected_fragment!r} in {errors!r}"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("<key>KeepAlive</key><true/>", True),
        ("<key>KeepAlive</key>\n  <true />", True),
        ("<key>KeepAlive</key>\n<dict><key>SuccessfulExit</key><false/></dict>", False),
        ("Avoid bare `<KeepAlive><true/>` (#321).", False),
    ],
)
def test_bare_keepalive_true_regex(text: str, expected: bool) -> None:
    assert (BARE_KEEPALIVE_TRUE_RE.search(text) is not None) is expected
