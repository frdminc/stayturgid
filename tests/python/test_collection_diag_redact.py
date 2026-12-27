"""Unit and parity tests for the shared Ansible collection diagnostic redactor.

Covers ``ansible_collections/stayturgid/android_common/plugins/module_utils/diag_redact.py``:
- Standalone stdlib-only importability (no ``control/`` dependency).
- Cross-collection sharing contract (``stayturgid.termux`` / ``stayturgid.play``
  depend on ``stayturgid.android_common``, matching ``plain_run.py``).
- Exact parity with ``control/lib/diag_redact.py`` across all shared redaction passes.
- Edge cases: Unicode horizontal whitespace, ASCII-only digits, curl
  ``-H``/``-HX-...``/``-sH``/``-su``, multiline quoted secrets, and escaped ``\\/`` URLs.
- Idempotency and O(N) linear scaling on adversarial inputs.

All fixtures are strictly low-entropy Gitleaks-clean test placeholders
(``aaaa1111``, ``bbbb1111``, RFC 5737 TEST-NET IPs, split literal helpers).
"""

from __future__ import annotations

import array
import ast
import importlib.util
import sys
import time
import unicodedata
from pathlib import Path

from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact as col_redact
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    DEFAULT_MAX_LEN,
    REDACTED,
    sanitize_diagnostic,
)
from control.lib import diag_redact as ctrl_redact

REPO = Path(__file__).resolve().parents[2]
COL_MOD_PATH = REPO / "ansible_collections/stayturgid/android_common/plugins/module_utils/diag_redact.py"


def _join(*parts: str) -> str:
    return "".join(parts)


class _BadStr:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def __str__(self) -> str:
        raise self._exc


def test_exports_standalone_stdlib_only_and_cross_collection_contract() -> None:
    assert col_redact.__all__ == ["DEFAULT_MAX_LEN", "REDACTED", "sanitize_diagnostic"]
    assert DEFAULT_MAX_LEN == ctrl_redact.DEFAULT_MAX_LEN == 512
    assert REDACTED == ctrl_redact.REDACTED == "[REDACTED]"

    # Collection module_util must stay strictly stdlib-only (no control/ or third-party imports).
    tree = ast.parse(COL_MOD_PATH.read_text(encoding="utf-8"), filename=str(COL_MOD_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    non_stdlib = imported - sys.stdlib_module_names
    assert non_stdlib == set(), f"unexpected non-stdlib imports: {sorted(non_stdlib)}"

    # Load directly by file path (simulating standalone collection / module_utils dir import).
    spec = importlib.util.spec_from_file_location("_standalone_col_diag_redact", COL_MOD_PATH)
    assert spec is not None and spec.loader is not None
    standalone = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(standalone)
    assert standalone.sanitize_diagnostic(_join("tok", "en=", "aaaa1111")) == f"token={REDACTED}"

    # Verify stayturgid.termux and stayturgid.play declare stayturgid.android_common >= 1.6.0
    # (same cross-collection sharing contract as plain_run.py).
    for col_name in ("termux", "play"):
        galaxy_text = (REPO / f"ansible_collections/stayturgid/{col_name}/galaxy.yml").read_text(encoding="utf-8")
        assert 'stayturgid.android_common: ">=1.6.0"' in galaxy_text, (
            f"stayturgid.{col_name}/galaxy.yml must declare stayturgid.android_common dependency"
        )


def test_parity_with_control_lib_across_shared_corpus() -> None:
    low_a = "aaaa1111"
    low_b = "bbbb1111"
    b64_low = _join("YWFh", "YTExMTE=")
    sk_proj = _join("sk-", "proj-", "aaaa1111bbbb1111")
    ghp_low = _join("ghp_", "aaaa1111bbbb1111cccc2222")
    jwt_low = _join("eyJ", "aaaaaaaaaa", ".eyJ", "bbbbbbbbbb", ".cccccccc11")
    pem_rsa = _join(
        "-----BEGIN ",
        "RSA PRIVATE KEY-----\n",
        "aaaa1111",
        "\n-----END ",
        "RSA PRIVATE KEY-----",
    )
    pem_pub = "-----BEGIN PUBLIC KEY-----\naaaa1111bbbb1111\n-----END PUBLIC KEY-----"
    ppk_blk = _join(
        "PuTTY-User-Key-File-3: ssh-ed25519\n",
        "Public-Lines: 1\n",
        "aaaa1111pub\n",
        "Private-",
        "Lines: 2\n",
        "aaaa1111\n",
        "bbbb1111\n",
        "Private-",
        "MAC: aaaa1111bbbb\n",
        "Tail: ok",
    )

    samples: list[tuple[object, int | None, int | None, bool]] = [
        (None, 512, None, True),
        ("", 512, None, True),
        ("plain diagnostic 192.0.2.10", 512, None, True),
        ("hello", 0, None, True),
        ("hello", None, 0, True),
        (_BadStr(RuntimeError("boom")), 512, None, True),
        (f"tok={sk_proj}".encode(), 512, None, True),
        (bytearray(f"tok={ghp_low}".encode()), 512, None, True),
        (memoryview(f"tok={jwt_low}".encode()), 512, None, True),
        (b"\xff\xfe " + _join("pass", "word=", low_a).encode(), 512, None, True),
        ("\x1b[31mred\x1b[0m \x1b]0;title\x07\u200b\u202eok\ud800", 512, None, True),
        ("a\r\nb\rc\u2028d\u2029e\tf", 512, None, False),
        ("a\r\nb\rc\u2028d\u2029e\tf", 512, None, True),
        (f"before\n{pem_rsa}\nafter", 512, None, False),
        (pem_pub, 512, None, False),
        (ppk_blk, 512, None, False),
        (_join("Private-", "Lines: ²"), 512, None, True),
        (_join("Private-", "Lines: ₂"), 512, None, True),
        (_join("Private-", "Lines: ٢"), 512, None, True),
        (_join("Private-", "Lines: ２"), 512, None, True),
        (_join("https://", "alice:", low_a, "@192.0.2.10/repo.git"), 512, None, True),
        (_join("https://", "alice:aa,aa11", "@198.51.100.20/repo"), 512, None, True),
        (_join(r"https:\/\/", "alice:", low_a, r"@192.0.2.10\/repo"), 512, None, True),
        (_join(r"https:\\/\\/", "alice:", low_a, r"@203.0.113.30\\/repo"), 512, None, True),
        (r"https:\/\/192.0.2.10\/path?email=alice@example.invalid", 512, None, True),
        ("alice@example.invalid https://192.0.2.10/ok", 512, None, True),
        (f"Authorization: Bearer {low_a}", 512, None, True),
        (f"Proxy-Authorization: Basic {b64_low}", 512, None, True),
        (f"Authorization=\u00a0Bearer {low_a}", 512, None, True),
        (f"Authorization=\u00a0Bearer\u00a0{low_a}", 512, None, True),
        (f"Authorization=\u00a0Bearer \u2003{low_a} ok=1", 512, None, True),
        (f"token:\u00a0Bearer {low_a}", 512, None, True),
        (f"token:\u00a0Bearer\u00a0{low_a}", 512, None, True),
        (f"token=\u3000Basic {b64_low}", 512, None, True),
        (f'curl -H "X-Custom: {low_a}" https://192.0.2.10', 512, None, True),
        (f"curl -H 'X-Custom: {low_a}' https://192.0.2.10", 512, None, True),
        (f'curl -H "Authorization: Bearer {low_a}" https://192.0.2.10', 512, None, True),
        (f'curl -H"X-Custom: {low_a}" https://192.0.2.10', 512, None, True),
        (f"curl -HX-Custom:{low_a}", 512, None, True),
        (f"curl -H X-Custom: {low_a}", 512, None, True),
        (f'curl -H="X-Custom: {low_a}"', 512, None, True),
        (f"['curl', '-H', 'X-Custom: {low_a}']", 512, None, True),
        (f'curl -h "X-Custom: {low_a}"', 512, None, True),
        ("grep -H pattern file", 512, None, True),
        ("df -H /tmp", 512, None, True),
        (_join("cu", "rl -u ", "alice:", low_a, " https://192.0.2.10"), 512, None, True),
        (_join("cu", "rl -u", "alice:", low_a, " https://192.0.2.10"), 512, None, True),
        ("sudo -u root id", 512, None, True),
        ("sudo -uroot id", 512, None, True),
        (_join("pass", 'word="', low_a, "\n", low_b, '"'), 512, None, False),
        (_join("pass", 'word="', low_a, "\u2028", low_b, '"'), 512, None, True),
        (_join("sec", "ret='", low_a, "\n", low_b, "'"), 512, None, False),
        (_join('{"msg": "{\\"tok', 'en\\": \\"', low_a, "\n", low_b, '\\"}"}'), 512, None, True),
        (_join("pass", 'word="', low_a, "\nnext line"), 512, None, False),
        (_join('{"api_', 'key": "', low_a, '", "ok": true}'), 512, None, True),
        (_join("api_", "key=", "${API_KEY}"), 512, None, True),
        ("tok=[REDACTED] end", 12, None, True),
        ("cafééé", None, 8, True),
        (_join("https://192.0.2.10/services/T1111/B2222/", low_a), 512, None, True),
        (_join("https://192.0.2.10/api/v1/webhooks/11112222/", low_a, "?wait=true"), 512, None, True),
        (_join("https://192.0.2.10/hooks/catch/11112222/", low_a), 512, None, True),
    ]

    for val, max_len, max_bytes, single_line in samples:
        col_out = col_redact.sanitize_diagnostic(val, max_len=max_len, max_bytes=max_bytes, single_line=single_line)
        ctrl_out = ctrl_redact.sanitize_diagnostic(val, max_len=max_len, max_bytes=max_bytes, single_line=single_line)
        assert col_out == ctrl_out, f"parity mismatch for {val!r}: col={col_out!r} ctrl={ctrl_out!r}"


def test_unicode_hws_and_ascii_only_digits() -> None:
    low_a = "aaaa1111"
    b64_low = _join("YWFh", "YTExMTE=")

    # Unicode horizontal whitespace (NBSP U+00A0, EM SPACE U+2003, IDEOGRAPHIC SPACE U+3000).
    assert sanitize_diagnostic(f"Authorization=\u00a0Bearer {low_a}") == f"Authorization=\u00a0Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Authorization=\u00a0Bearer\u00a0{low_a}") == f"Authorization=\u00a0Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Authorization=\u00a0Bearer \u2003{low_a} ok=1") == (
        f"Authorization=\u00a0Bearer {REDACTED} ok=1"
    )
    assert sanitize_diagnostic(f'Authorization=\u00a0"Bearer {low_a}"') == f'Authorization=\u00a0"Bearer {REDACTED}"'
    assert sanitize_diagnostic(_join("Authorization=\u00a0Digest ", 'username="alice", response="', low_a, '"')) == (
        f"Authorization=\u00a0Digest {REDACTED}"
    )
    assert sanitize_diagnostic(f"token:\u00a0Bearer {low_a}") == f"token:\u00a0Bearer {REDACTED}"
    assert sanitize_diagnostic(f"token:\u00a0Bearer\u00a0{low_a}") == f"token:\u00a0{REDACTED}"
    assert sanitize_diagnostic(f"token=\u3000Basic {b64_low}") == f"token=\u3000Basic {REDACTED}"
    assert sanitize_diagnostic("token:\u00a0") == "token:"
    assert sanitize_diagnostic("token:\u00a0", single_line=False) == "token:\u00a0"

    # Non-ASCII digits must not crash PPK Private-Lines parsing or falsely trigger numeric token rules.
    for non_ascii_digit in ("²", "₂", "٢", "２"):
        sample = _join("Private-", "Lines: ", non_ascii_digit)
        out = sanitize_diagnostic(sample)
        assert out == sample
        assert sanitize_diagnostic(out) == out

    # Non-ASCII digits in Telegram-like shape are not treated as ASCII bot IDs.
    non_ascii_tg = _join("٢٢٢٢٢٢٢٢", ":AA", "a" * 32)
    assert sanitize_diagnostic(non_ascii_tg) == non_ascii_tg
    # ASCII digits in Telegram-like shape ARE redacted.
    ascii_tg = _join("11112222", ":AA", "a" * 32)
    assert sanitize_diagnostic(ascii_tg) == REDACTED

    # Non-ASCII PEM label letters do not match private PEM header.
    non_ascii_pem = _join("-----BEGIN ", "É PRIVATE KEY-----\n", "body\n", "-----END ", "É PRIVATE KEY-----")
    assert sanitize_diagnostic(non_ascii_pem, single_line=False) == non_ascii_pem


def test_curl_header_and_bundled_short_flags() -> None:
    low_a = "aaaa1111"
    low_b = "bbbb1111"
    creds = _join("alice", ":", low_a)

    # Standard -H and attached -HX-... forms.
    assert sanitize_diagnostic(f'curl -H "X-Custom: {low_a}" https://192.0.2.10') == (
        f'curl -H "{REDACTED}" https://192.0.2.10'
    )
    assert sanitize_diagnostic(f"curl -H 'X-Custom: {low_a}' https://192.0.2.10") == (
        f"curl -H '{REDACTED}' https://192.0.2.10"
    )
    assert sanitize_diagnostic(f"curl -HX-Custom:{low_a}") == f"curl -H{REDACTED}"
    assert sanitize_diagnostic(f'curl -H"X-Custom: {low_a}" https://192.0.2.10') == (
        f'curl -H"{REDACTED}" https://192.0.2.10'
    )
    assert sanitize_diagnostic(f'curl -H="X-Custom: {low_a}"') == f'curl -H="{REDACTED}"'

    # Bundled curl short flags: -sH, -sHX-..., -fsSLH, -su, -su..., -fsSu, -sU.
    assert sanitize_diagnostic(f'curl -sH "X-Custom: {low_a}" https://192.0.2.10') == (
        f'curl -sH "{REDACTED}" https://192.0.2.10'
    )
    assert sanitize_diagnostic(f"curl -sH 'X-Custom: {low_a}' https://192.0.2.10") == (
        f"curl -sH '{REDACTED}' https://192.0.2.10"
    )
    assert sanitize_diagnostic(f'curl -sH"X-Custom: {low_a}" https://192.0.2.10') == (
        f'curl -sH"{REDACTED}" https://192.0.2.10'
    )
    assert sanitize_diagnostic(f"curl -sHX-Custom:{low_a}") == f"curl -sH{REDACTED}"
    assert sanitize_diagnostic(f"curl -sHHeader:{low_a}") == f"curl -sH{REDACTED}"
    assert sanitize_diagnostic(f"curl -sH X-Custom: {low_a}") == f"curl -sH {REDACTED}"
    assert sanitize_diagnostic(f'curl -fsSLH "X-Custom: {low_a}" https://192.0.2.10') == (
        f'curl -fsSLH "{REDACTED}" https://192.0.2.10'
    )
    assert sanitize_diagnostic(f'curl -sH "Authorization: Bearer {low_a}" https://192.0.2.10') == (
        f'curl -sH "Authorization: Bearer {REDACTED}" https://192.0.2.10'
    )
    assert sanitize_diagnostic(f'curl -sH"Authorization: Bearer {low_a}" https://192.0.2.10') == (
        f'curl -sH"Authorization: Bearer {REDACTED}" https://192.0.2.10'
    )
    assert sanitize_diagnostic(f"['curl', '-sH', 'X-Custom: {low_a}']") == f"['curl', '-sH', '{REDACTED}']"
    assert sanitize_diagnostic(f'[\\"curl\\", \\"-sH\\", \\"X-Custom: {low_a}\\"]') == (
        f'[\\"curl\\", \\"-sH\\", \\"{REDACTED}\\"]'
    )

    curl_bin = _join("cu", "rl")
    assert sanitize_diagnostic(f"{curl_bin} -su {creds} https://192.0.2.10") == (
        f"{curl_bin} -su {REDACTED} https://192.0.2.10"
    )
    assert sanitize_diagnostic(f"{curl_bin} -su{creds} https://192.0.2.10") == (
        f"{curl_bin} -su{REDACTED} https://192.0.2.10"
    )
    assert sanitize_diagnostic(f'{curl_bin} -su"{creds}" https://192.0.2.10') == (
        f'{curl_bin} -su"{REDACTED}" https://192.0.2.10'
    )
    assert sanitize_diagnostic(f"{curl_bin} -su={creds} https://192.0.2.10") == (
        f"{curl_bin} -su={REDACTED} https://192.0.2.10"
    )
    assert sanitize_diagnostic(f"{curl_bin} -fsSu {creds} https://192.0.2.10") == (
        f"{curl_bin} -fsSu {REDACTED} https://192.0.2.10"
    )
    assert sanitize_diagnostic(f"{curl_bin} -sU {creds} https://192.0.2.10") == (
        f"{curl_bin} -sU {REDACTED} https://192.0.2.10"
    )
    assert sanitize_diagnostic(f"['{curl_bin}', '-su', '{creds}']") == f"['{curl_bin}', '-su', '{REDACTED}']"
    assert sanitize_diagnostic(f'{curl_bin} -sH "X-Custom: {low_a}" -su {creds}') == (
        f'{curl_bin} -sH "{REDACTED}" -su {REDACTED}'
    )

    # Non-header -H / -sH must NOT mask subsequent secret flags on the same line.
    assert sanitize_diagnostic(f"grep -H pattern --token {low_a}") == f"grep -H pattern --token {REDACTED}"
    assert sanitize_diagnostic(f"grep -H http://192.0.2.10 --token {low_a}") == (
        f"grep -H http://192.0.2.10 --token {REDACTED}"
    )
    assert sanitize_diagnostic(_join("cu", "rl -sH foo ", "-u ", "alice:", low_b)) == (
        f"{curl_bin} -sH foo -u {REDACTED}"
    )

    # False-positive preservation for non-secret uses of short/bundled flags.
    for safe in (
        "sudo -u root id",
        "sudo -uroot id",
        "sudo -su root id",
        "sudo -suroot id",
        "ls -sH /tmp",
        "grep -H pattern file",
        "grep -sH pattern file",
        "grep -RH pattern file",
        "diff -ru file1:1 file2:2",
        "df -H /tmp",
        "cmd -timeout:30 -debug:1 -status:ok",
        "cmd --AUTH-MODE basic --token-file /etc/tok",
        f"{curl_bin} -su{REDACTED} https://192.0.2.10",
        _join("cu", "rl -su ", "alice:", REDACTED, " https://192.0.2.10"),
        f"{curl_bin} -sH{REDACTED}",
    ):
        assert sanitize_diagnostic(safe) == safe


def test_multiline_quoted_secrets_and_escaped_slashes() -> None:
    p1, p2 = "aaaa1111", "bbbb1111"

    for sep in ("\n", "\r", "\r\n", "\u2028", "\u2029"):
        raw = _join("pass", 'word="', p1, sep, p2, '"')
        assert sanitize_diagnostic(raw, single_line=False) == f'password="{REDACTED}"'
        assert sanitize_diagnostic(raw, single_line=True) == f'password="{REDACTED}"'

    assert sanitize_diagnostic(_join("sec", "ret='", p1, "\n", p2, "'"), single_line=False) == f"secret='{REDACTED}'"
    assert sanitize_diagnostic(f'cmd --token "{p1}\u2028{p2}" --ok') == f'cmd --token "{REDACTED}" --ok'
    assert sanitize_diagnostic(f'Authorization: "Bearer {p1}\n{p2}"') == f'Authorization: "Bearer {REDACTED}"'
    assert sanitize_diagnostic(f'curl -sH "X-Custom: {p1}\n{p2}"') == f'curl -sH "{REDACTED}"'
    assert sanitize_diagnostic(_join('{"msg": "{\\"tok', 'en\\": \\"', p1, "\n", p2, '\\"}"}')) == (
        f'{{"msg": "{{\\"token\\": \\"{REDACTED}\\"}}"}}'
    )
    assert sanitize_diagnostic(_join("pass", 'word="', p1, "\\\n", p2, '"')) == f'password="{REDACTED}"'
    assert sanitize_diagnostic(_join("pass", 'word="', p1, "\nnext line"), single_line=False) == (
        f'password="{REDACTED}"\nnext line'
    )

    # JSON-escaped URL slashes (single- and double-escaped).
    assert sanitize_diagnostic(_join(r"https:\/\/", "alice:", p1, r"@192.0.2.10\/repo")) == (
        rf"https:\/\/{REDACTED}@192.0.2.10\/repo"
    )
    assert sanitize_diagnostic(_join(r"https:\\/\\/", "alice:", p1, r"@198.51.100.20\\/repo")) == (
        rf"https:\\/\\/{REDACTED}@198.51.100.20\\/repo"
    )
    assert sanitize_diagnostic(_join(r"https:\/\/192.0.2.10,https:\/\/", "alice:aa,11", r"@203.0.113.30\/repo")) == (
        rf"https:\/\/192.0.2.10,https:\/\/{REDACTED}@203.0.113.30\/repo"
    )
    plain_esc = r"https:\/\/192.0.2.10\/path?email=alice@example.invalid"
    assert sanitize_diagnostic(plain_esc) == plain_esc


def test_coercion_raw_cap_and_truncation_safety() -> None:
    released = memoryview(bytearray(b"aaaa1111"))
    released.release()
    assert sanitize_diagnostic(released) == "<unprintable>"
    assert sanitize_diagnostic(_BadStr(ValueError("err"))) == "<unprintable>"

    strided = memoryview(bytearray(b"tXoXkXeXnX=XaXaXaX1"))[::2]
    assert sanitize_diagnostic(strided) == f"token={REDACTED}"
    int_view = memoryview(array.array("i", [0x6161, 0x6262]))
    assert isinstance(sanitize_diagnostic(int_view), str)

    # Token crossing _MAX_RAW_CHARS must not leak partial prefix.
    gh_tok = _join("ghp_", "aaaa1111bbbb1111cccc2222")
    cross_cut = "a" * (65_536 - 5) + " " + gh_tok
    out_cut = sanitize_diagnostic(cross_cut, max_len=70_000)
    assert "ghp_" not in out_cut
    assert "[REDAC" not in out_cut
    assert len(out_cut) <= 65_536

    # UTF-8 and [REDACTED] atomic truncation.
    assert sanitize_diagnostic("tok=[REDACTED] end", max_len=12) == "tok=..."
    assert sanitize_diagnostic("cafééé", max_len=None, max_bytes=8) == "café..."
    assert sanitize_diagnostic("😀😀😀", max_len=None, max_bytes=3) == ""
    out_surr = sanitize_diagnostic("ok \ud800\udfff end")
    assert out_surr == "ok end"
    assert all(unicodedata.category(ch) != "Cs" for ch in out_surr)


def test_escaped_whitespace_and_lowercase_basic_creds() -> None:
    # Backslash-escaped horizontal whitespace in unquoted secrets (odd vs even backslash runs).
    assert sanitize_diagnostic(_join("pass", "word=", "aaaa", "\\ ", "bbbb")) == f"password={REDACTED}"
    assert sanitize_diagnostic(_join("cmd --pass", "word ", "aaaa", "\\ ", "bbbb")) == f"cmd --password {REDACTED}"
    assert sanitize_diagnostic(_join("pass", "word=", "aaaa", "\\ ", "bbbb ok=1")) == f"password={REDACTED} ok=1"
    assert sanitize_diagnostic(_join("pass", "word=", "aaaa", "\\\t", "bbbb")) == f"password={REDACTED}"
    assert sanitize_diagnostic(_join("pass", "word=", "aaaa", "\\\\\\ ", "bbbb")) == f"password={REDACTED}"
    assert sanitize_diagnostic(_join("pass", "word=", "aaaa", "\\\\ ", "bbbb")) == f"password={REDACTED} bbbb"
    assert sanitize_diagnostic(_join("cmd --pass", "word ", "aaaa", "\\\\ ", "bbbb")) == (
        f"cmd --password {REDACTED} bbbb"
    )
    assert sanitize_diagnostic(_join("pass", "word=", "aaaa", "\\\n", "ok=1"), single_line=False) == (
        f"password={REDACTED}\nok=1"
    )

    # All-lowercase Base64 Basic credentials decoding to printable user:pass are redacted; prose preserved.
    assert sanitize_diagnostic(_join("Basic ", "cj", "py")) == f"Basic {REDACTED}"
    assert sanitize_diagnostic(_join("Basic ", "cz", "py")) == f"Basic {REDACTED}"
    assert sanitize_diagnostic("Basic auth failed") == "Basic auth failed"
    assert sanitize_diagnostic("Basic setup") == "Basic setup"
    assert sanitize_diagnostic("Basic Only") == "Basic Only"
    assert sanitize_diagnostic("Basic authentication failed") == "Basic authentication failed"


def test_raw_truncated_url_shell_fragments_jwt_and_placeholder_idempotency() -> None:
    low_a = "aaaa1111"
    low_b = "bbbb1111"
    curl_bin = _join("cu", "rl")

    # 1. raw_truncated URL userinfo when raw cap cuts before '@'.
    trunc_url = _join("https://", "alice:", low_a) + ("b" * 70_000) + "@192.0.2.10/path"
    out_trunc_url = sanitize_diagnostic(trunc_url, max_len=200)
    assert out_trunc_url == f"https://{REDACTED}"
    assert low_a not in out_trunc_url
    assert sanitize_diagnostic(out_trunc_url, max_len=200) == out_trunc_url

    trunc_no_colon = _join("https://", "alice") + ("a" * 70_000) + _join(":", low_a, "@192.0.2.10/path")
    out_no_colon = sanitize_diagnostic(trunc_no_colon, max_len=200)
    assert out_no_colon == f"https://{REDACTED}"
    assert "alice" not in out_no_colon

    # Truncated plain host:port (with valid ASCII port) at the raw-cap boundary is preserved.
    pad_host = ("\u200b" * (65_536 + 4_096 - len("https://192.0.2.10:8080"))) + "https://192.0.2.10:8080/more"
    assert sanitize_diagnostic(pad_host, max_len=200) == "https://192.0.2.10:8080"

    # 2. Adjacent shell-quoted and unquoted fragments on CLI flags.
    assert sanitize_diagnostic(f"cmd --token '{low_a}''{low_b}'") == f"cmd --token {REDACTED}"
    assert sanitize_diagnostic(f"cmd --token '{low_a}''{low_b}' --ok") == f"cmd --token {REDACTED} --ok"
    assert sanitize_diagnostic(f'cmd --token "{low_a}""{low_b}" --ok') == f"cmd --token {REDACTED} --ok"
    assert sanitize_diagnostic(f"cmd --token {low_a}'{low_b}' --ok") == f"cmd --token {REDACTED} --ok"
    assert sanitize_diagnostic(f"cmd --token '{low_a}'\\ '{low_b}' --ok") == f"cmd --token {REDACTED} --ok"
    assert sanitize_diagnostic(f"cmd --token {low_a}\\ {low_b} --ok") == f"cmd --token {REDACTED} --ok"
    assert sanitize_diagnostic(_join(curl_bin, " -u ", "alice:", "'", low_a, "' https://192.0.2.10")) == (
        f"{curl_bin} -u {REDACTED} https://192.0.2.10"
    )
    assert sanitize_diagnostic(f"{curl_bin} -H 'X-Custom: ''{low_a}' https://192.0.2.10") == (
        f"{curl_bin} -H {REDACTED} https://192.0.2.10"
    )
    # Single quoted token inside outer string quotes preserves outer quote.
    assert sanitize_diagnostic(f"'cmd --token \"{low_a}\"'") == f"'cmd --token \"{REDACTED}\"'"
    assert sanitize_diagnostic("sudo -u 'ro''ot' id") == "sudo -u 'ro''ot' id"

    # 3. Linear JWT redaction (including prefixed _ boundary and eyJ_ flood < 20ms).
    jwt_low = _join("eyJ", "aaaaaaaaaa", ".eyJ", "bbbbbbbbbb", ".cccccccc11")
    assert sanitize_diagnostic(f"jwt_{jwt_low}") == f"jwt_{REDACTED}"
    t0 = time.process_time()
    out_flood = sanitize_diagnostic("eyJ_" * 16_000, max_len=None)
    elapsed = time.process_time() - t0
    assert out_flood == "eyJ_" * 16_000
    assert elapsed < 0.05, f"eyJ_ flood too slow: {elapsed:.4f}s"

    # 4. Truncated [REDACTED]... placeholder idempotency (and fail-closed on appended secret).
    trunc_kv = sanitize_diagnostic(_join("tok", "en=", low_a, " trailing"), max_len=19)
    assert trunc_kv == f"token={REDACTED}..."
    assert sanitize_diagnostic(trunc_kv, max_len=19) == trunc_kv
    assert sanitize_diagnostic(_join("tok", "en=", REDACTED, "...", low_a)) == f"token={REDACTED}"


def test_idempotency_including_bundled_curl_flags() -> None:
    low_a = "aaaa1111"
    low_b = "bbbb1111"
    creds = _join("alice", ":", low_a)
    curl_bin = _join("cu", "rl")
    samples = [
        f'{curl_bin} -H "X-Custom: {low_a}" https://192.0.2.10',
        f"{curl_bin} -HX-Custom:{low_a}",
        f'{curl_bin} -sH "X-Custom: {low_a}" https://192.0.2.10',
        f"{curl_bin} -sHX-Custom:{low_a}",
        f'{curl_bin} -fsSLH "X-Custom: {low_a}" https://192.0.2.10',
        f'{curl_bin} -sH "Authorization: Bearer {low_a}" https://192.0.2.10',
        f"{curl_bin} -su {creds} https://192.0.2.10",
        f"{curl_bin} -su{creds} https://192.0.2.10",
        f'{curl_bin} -su"{creds}" https://192.0.2.10',
        f"{curl_bin} -fsSu {creds} https://192.0.2.10",
        f"['{curl_bin}', '-sH', 'X-Custom: {low_a}']",
        f"['{curl_bin}', '-su', '{creds}']",
        f"grep -H pattern --token {low_a}",
        f"Authorization=\u00a0Bearer\u00a0{low_a}",
        _join("pass", 'word="', low_a, "\n", low_b, '"'),
        _join(r"https:\/\/", creds, r"@192.0.2.10\/repo"),
        _join("Private-", "Lines: ²"),
        _join("pass", "word=", "aaaa", "\\ ", "bbbb"),
        _join("pass", "word=", "aaaa", "\\\\ ", "bbbb"),
        _join("Basic ", "cj", "py"),
        f"cmd --token '{low_a}''{low_b}' --ok",
    ]
    for sample in samples:
        p1 = sanitize_diagnostic(sample, max_len=200, single_line=True)
        p2 = sanitize_diagnostic(p1, max_len=200, single_line=True)
        p3 = sanitize_diagnostic(p2, max_len=200, single_line=True)
        assert p1 == p2 == p3, f"non-idempotent for {sample!r}: {p1!r} -> {p2!r} -> {p3!r}"


def _measure_process_time(
    fn_input: str,
    *,
    max_len: int | None,
    max_bytes: int | None = None,
    reps: int = 3,
) -> float:
    best = float("inf")
    for _ in range(reps):
        t0 = time.process_time()
        sanitize_diagnostic(fn_input, max_len=max_len, max_bytes=max_bytes)
        best = min(best, time.process_time() - t0)
    return best


def test_linear_time_adversarial_inputs() -> None:
    unclosed_pem_unit = _join("-----BEGIN ", "RSA PRIVATE KEY-----")
    ppk_inline_mac_unit = _join("Private-", "Lines: 1 aaaa ", "Private-", "MAC: bbbb ")

    builders = [
        ("unclosed_pem", lambda n: unclosed_pem_unit * n, 100),
        ("ppk_inline_mac", lambda n: ppk_inline_mac_unit * n, 500),
        ("eyJ_flood", lambda n: "eyJ_" * n, 500),
        ("eyJ_dot_flood", lambda n: "eyJ.eyJ" * n, 200),
        ("url_at_chain", lambda n: "https://" + "a@" * n + "192.0.2.10/", 200),
        ("multiline_unclosed_quote", lambda n: _join("pass", 'word="a\n') * n, 200),
        ("escaped_hws_chain", lambda n: _join("pass", "word=") + ("a\\ " * n), 200),
        ("basic_lower_chain", lambda n: _join("Basic ", "cj", "py ") * n, 200),
        ("shell_unclosed_outer_quote", lambda n: '--token "a"\'\n' * n, 200),
        ("dash_H_space_flood", lambda n: "-H " * n, 200),
        ("dash_H_dot_flood", lambda n: "-H." * n, 200),
        ("dash_H_url_flood", lambda n: "-H https://192.0.2.10/ " * n, 200),
        ("dash_sH_space_flood", lambda n: "-sH " * n, 200),
        ("dash_su_flood", lambda n: "-su " * n, 200),
        ("esc_osc", lambda n: "\x1b]" * n, 200),
        ("kv_prefix", lambda n: "a" * n + _join("_pass", "word=", "aaaa1111"), 1000),
    ]
    for name, build, base_n in builders:
        t1 = _measure_process_time(build(base_n), max_len=None, max_bytes=None, reps=5)
        t4 = _measure_process_time(build(base_n * 4), max_len=None, max_bytes=None, reps=5)
        t16 = _measure_process_time(build(base_n * 16), max_len=None, max_bytes=None, reps=5)
        assert t4 <= max(t1 * 12.0, 0.01), f"{name} 4N ratio too high: N={t1:.5f}s 4N={t4:.5f}s"
        assert t16 <= max(t1 * 48.0, 0.02), f"{name} 16N ratio too high: N={t1:.5f}s 16N={t16:.5f}s"


def test_linear_time_dash_h_url_flood_unbounded() -> None:
    unit = "-H https://192.0.2.10/ "
    sample_20k = unit * 20_000
    assert sanitize_diagnostic(sample_20k, max_len=None, max_bytes=None) == sample_20k.strip()

    # Verify O(N) scaling up to 20,000 repetitions with both output limits disabled.
    t1 = _measure_process_time(unit * 1_250, max_len=None, max_bytes=None, reps=3)
    t4 = _measure_process_time(unit * 5_000, max_len=None, max_bytes=None, reps=3)
    t16 = _measure_process_time(sample_20k, max_len=None, max_bytes=None, reps=3)
    assert t4 <= max(t1 * 8.0, 0.02), f"dash_H_url_flood 4N ratio too high: N={t1:.5f}s 4N={t4:.5f}s"
    assert t16 <= max(t1 * 32.0, 0.05), f"dash_H_url_flood 16N ratio too high: N={t1:.5f}s 16N={t16:.5f}s"
    assert t16 < 2.0, f"dash_H_url_flood 20k too slow: {t16:.4f}s"

    # Directly verify _looks_like_header_at stays O(1) independent of suffix length (no text[i:] copy).
    assert not col_redact._looks_like_header_at(r"-H https:\/\/192.0.2.10/ ", 3)
    assert not col_redact._looks_like_header_at(r"-H https:\\/192.0.2.10/ ", 3)
    assert col_redact._looks_like_header_at("-H X-Custom: aaaa1111", 3)

    sample_1k = unit * 1_000
    t_small = float("inf")
    t_large = float("inf")
    for _ in range(3):
        t0 = time.process_time()
        for _ in range(2_000):
            assert not col_redact._looks_like_header_at(sample_1k, 3)
        t_small = min(t_small, time.process_time() - t0)
        t0 = time.process_time()
        for _ in range(2_000):
            assert not col_redact._looks_like_header_at(sample_20k, 3)
        t_large = min(t_large, time.process_time() - t0)
    assert t_large <= max(t_small * 4.0, 0.01), (
        f"_looks_like_header_at not O(1) wrt suffix length: 1k={t_small:.5f}s 20k={t_large:.5f}s"
    )
