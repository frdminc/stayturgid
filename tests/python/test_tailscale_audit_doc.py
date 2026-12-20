"""Static drift checks for docs/operations/tailscale-repair-redundancy-audit.md (#201)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT_DOC = ROOT / "docs/operations/tailscale-repair-redundancy-audit.md"
HOST_SERVICE = ROOT / "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/HostService.kt"

BACKTICK_RE = re.compile(r"`([^`\n]+)`")
REPO_PREFIXES = ("device/", "control/", "ansible/", "ansible_collections/", "tests/", "docs/")
LINE_SUFFIX_RE = re.compile(r":\d+(?:-\d+)?$")
TEMPLATE_MARKERS = ("*", "?", "<", ">", "{", "}", "...")


def _kotlin_function_body(source: str, name: str) -> str:
    """Return the brace-delimited body of a Kotlin function named ``name``."""
    match = re.search(rf"\bfun\s+{re.escape(name)}\s*\([^)]*\)\s*\{{", source)
    assert match is not None, f"Kotlin function {name}() not found"
    start = match.end() - 1
    depth = 0
    for idx in range(start, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start : idx + 1]
    raise AssertionError(f"Unclosed braces in Kotlin function {name}()")


def _extract_repo_paths(markdown: str) -> list[str]:
    """Return normalized repo-relative file paths cited inside inline backticks."""
    paths: list[str] = []
    for raw in BACKTICK_RE.findall(markdown):
        candidate = raw.strip().removeprefix("./")
        if not candidate.startswith(REPO_PREFIXES):
            continue
        if any(marker in candidate for marker in TEMPLATE_MARKERS):
            continue
        # Only take the path token if prose/whitespace follows inside backticks.
        token = candidate.split()[0]
        if token.endswith("/"):
            continue
        normalized = LINE_SUFFIX_RE.sub("", token)
        paths.append(normalized)
    return paths


def test_host_service_constants_and_screen_guard() -> None:
    source = HOST_SERVICE.read_text(encoding="utf-8")
    assert re.search(r"\bconst\s+val\s+COMONTOR_INTERVAL_MS\b", source)
    assert re.search(r"\bconst\s+val\s+PING_INTERVAL_MS\b", source)
    body = _kotlin_function_body(source, "callPingAwake")
    assert "if (!screenOn)" in body


def test_audit_doc_key_terms_and_no_local_paths() -> None:
    text = AUDIT_DOC.read_text(encoding="utf-8")
    assert "callPingAwake" in text
    assert "screenOn" in text
    assert "COMONTOR_INTERVAL_MS" in text
    assert "COMONITOR_INTERVAL_MS" not in text
    assert "/home/antigravity" not in text


def test_extract_repo_paths_handles_line_suffixes_and_templates() -> None:
    sample = (
        "See `control/bin/fleet_health_monitor.py:593-659`, "
        "`device/native-agent/app/src/main/kotlin/org/stayturgid/agent/HostService.kt:681`, "
        "`docs/<name>__watchdog.log`, `tests/*.py`, `ansible/{a,b}.yml`, "
        "`docs/operations/...`, and `device/termux/`."
    )
    assert _extract_repo_paths(sample) == [
        "control/bin/fleet_health_monitor.py",
        "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/HostService.kt",
    ]


def test_audit_doc_cited_repo_paths_exist() -> None:
    text = AUDIT_DOC.read_text(encoding="utf-8")
    paths = _extract_repo_paths(text)
    assert paths, "Expected at least one repo-relative path citation in audit doc"
    missing = [path for path in paths if not (ROOT / path).is_file()]
    assert not missing, "Audit doc cites missing repo-relative files:\n" + "\n".join(sorted(set(missing)))
