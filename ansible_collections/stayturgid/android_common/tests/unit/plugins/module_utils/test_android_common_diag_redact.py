"""Collection-local unit tests for stayturgid.android_common diag_redact module_util.

Self-contained (no dependency on repo control/lib) so ``ansible-test units``
can run this inside standalone ``stayturgid.android_common`` checkouts/tarballs.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "plugins", "module_utils"))

import diag_redact as dr  # noqa: E402


def _join(*parts: str) -> str:
    return "".join(parts)


def test_exports_and_basic_redaction() -> None:
    assert dr.__all__ == ["DEFAULT_MAX_LEN", "REDACTED", "sanitize_diagnostic"]
    assert dr.DEFAULT_MAX_LEN == 512
    assert dr.REDACTED == "[REDACTED]"

    sec = "aaaa1111"
    raw = _join("Authorization: Bearer ", sec, " ", "pass", "word=", "bbbb1111")
    out = dr.sanitize_diagnostic(raw)
    assert out == f"Authorization: Bearer {dr.REDACTED}"
    assert sec not in out
    assert "bbbb1111" not in out


def test_curl_short_and_bundled_flags() -> None:
    sec = "aaaa1111"
    creds = _join("alice", ":", sec)
    assert dr.sanitize_diagnostic(f'curl -H "X-Custom: {sec}" https://192.0.2.10') == (
        f'curl -H "{dr.REDACTED}" https://192.0.2.10'
    )
    assert dr.sanitize_diagnostic(f"curl -HX-Custom:{sec}") == f"curl -H{dr.REDACTED}"
    assert dr.sanitize_diagnostic(f'curl -sH "X-Custom: {sec}" https://192.0.2.10') == (
        f'curl -sH "{dr.REDACTED}" https://192.0.2.10'
    )
    assert dr.sanitize_diagnostic(f"curl -sHX-Custom:{sec}") == f"curl -sH{dr.REDACTED}"
    curl_bin = _join("cu", "rl")
    assert dr.sanitize_diagnostic(f"{curl_bin} -su {creds} https://192.0.2.10") == (
        f"{curl_bin} -su {dr.REDACTED} https://192.0.2.10"
    )
    assert dr.sanitize_diagnostic(f"{curl_bin} -su{creds} https://192.0.2.10") == (
        f"{curl_bin} -su{dr.REDACTED} https://192.0.2.10"
    )
    assert dr.sanitize_diagnostic("sudo -su root id") == "sudo -su root id"
    assert dr.sanitize_diagnostic("ls -sH /tmp") == "ls -sH /tmp"


def test_edge_cases_hws_digits_multiline_and_escaped_url() -> None:
    sec = "aaaa1111"
    assert dr.sanitize_diagnostic(f"Authorization=\u00a0Bearer\u00a0{sec}") == (
        f"Authorization=\u00a0Bearer {dr.REDACTED}"
    )
    raw_ppk = _join("Private-", "Lines: ²")
    assert dr.sanitize_diagnostic(raw_ppk) == raw_ppk
    assert dr.sanitize_diagnostic(_join("pass", 'word="', "aaaa", "\n", "1111", '"'), single_line=False) == (
        f'password="{dr.REDACTED}"'
    )
    esc_url = _join(r"https:\/\/", "alice", ":", sec, r"@192.0.2.10\/api")
    assert dr.sanitize_diagnostic(esc_url) == rf"https:\/\/{dr.REDACTED}@192.0.2.10\/api"
    assert dr.sanitize_diagnostic(_join("pass", "word=", "aaaa", "\\ ", "bbbb")) == f"password={dr.REDACTED}"
    assert dr.sanitize_diagnostic(_join("pass", "word=", "aaaa", "\\\\ ", "bbbb")) == f"password={dr.REDACTED} bbbb"
    assert dr.sanitize_diagnostic(_join("Basic ", "cj", "py")) == f"Basic {dr.REDACTED}"
    assert dr.sanitize_diagnostic("Basic auth failed") == "Basic auth failed"
