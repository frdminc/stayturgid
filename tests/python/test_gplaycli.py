"""Unit tests for control/tools/play/gplaycli.py hardening and sanitize_diagnostic."""

from __future__ import annotations

import base64
import errno
import importlib.util
import os
import shutil
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "control/tools/play/gplaycli.py"
CANARY = "Z9X8C7V6B5N4M3L2K1"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_gplaycli() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gplaycli_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gplaycli: Any = _load_gplaycli()


def _make_fake_py(tmp_path: Path, body: str, name: str = "fake_py") -> Path:
    path = tmp_path / name
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _core_probes() -> list[tuple[str, str, list[str]]]:
    der_pkcs8 = base64.b64encode(
        b"\x30\x82\x00\x40\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7" + b"\x41" * 44
    ).decode("ascii")
    ed25519_der = base64.b64encode(
        b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20" + b"\x43" * 32
    ).decode("ascii")
    return [
        (
            "openai_sk",
            _join("err ", "s", "k-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
            ["AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
        ),
        (
            "openai_sk_legacy",
            _join("err ", "s", "k-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
            ["AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
        ),
        (
            "anthropic_sk",
            _join("err ", "s", "k-", "ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
            ["AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
        ),
        (
            "google_aiza",
            _join("key=", "AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWxYz0123456"),
            ["SyAbCdEfGhIjKlMnOpQrStUvWxYz0123456"],
        ),
        (
            "gitlab_pat",
            _join("tok ", "gl", "pat-", "AbCdEfGhIjKlMnOpQrStUvWx"),
            ["AbCdEfGhIjKlMnOpQrStUvWx"],
        ),
        (
            "gh_pat",
            _join("gh ", "gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"),
            ["AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"],
        ),
        (
            "hf_tok",
            _join("hf ", "h", "f_", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
            ["AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
        ),
        (
            "jwt",
            _join(
                "hdr ",
                "eyJ",
                "hbGciOiJIUzI1NiJ9",
                ".",
                "eyJ",
                "zdWIiOiIxMjM0NTY3ODkwIn0",
                ".",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y",
            ),
            ["SflKxwRJSMeKKF2QT4fwpMeJf36POk6y", "zdWIiOiIxMjM0NTY3ODkwIn0"],
        ),
        ("cookie_hdr", f"Cookie: sid={CANARY}; other=val\nNext: ok", [CANARY]),
        ("set_cookie_hdr", f"Set-Cookie: session={CANARY}; HttpOnly; Path=/", [CANARY]),
        (
            "pem_pgp",
            _join("-----BEGIN ", "PRIVATE KEY-----\nMII", CANARY, "AAAA\n-----END ", "PRIVATE KEY-----"),
            [CANARY],
        ),
        (
            "pgp_priv",
            _join("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----\nlQ", CANARY, "\n-----END ", "PGP PRIVATE KEY BLOCK-----"),
            [CANARY],
        ),
        ("pem_truncated", _join("-----BEGIN ", "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC", CANARY), [CANARY]),
        (
            "pem_escaped",
            _join('{"k":"-----BEGIN ', "RSA PRIVATE KEY-----\\nMII", CANARY, "\\n-----END ", 'RSA PRIVATE KEY-----"}'),
            [CANARY],
        ),
        (
            "ppk_headered",
            f"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n"
            f"AAAA{CANARY}BBBB\nPrivate-MAC: deadbeef0123456789abcdef0123456789abcdef",
            [CANARY, "deadbeef0123456789abcdef"],
        ),
        ("ppk_hash_only", "Private-Hash: deadbeef0123456789abcdef0123456789abcdef", ["deadbeef0123456789abcdef"]),
        ("ppk_mac_only", "Private-MAC: deadbeef0123456789abcdef0123456789abcdef", ["deadbeef0123456789abcdef"]),
        (
            "ppk_headerless_esc",
            f"Private-Lines: 2\\nAAAA{CANARY}BBBBCCCC\\nDDDD{CANARY}EEEEFFFF\\nPrivate-MAC: deadbeef0123456789abcdef",
            [CANARY, "deadbeef0123456789abcdef"],
        ),
        (
            "age_secret_upper",
            _join("AGE-SECRET-KEY-", "1", "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"),
            ["QPZRY9X8GF2TVDW0S3JN"],
        ),
        ("age_secret_lower_20", _join("age-secret-key-", "1", "qpzry9x8gf2tvdw0s3jn"), ["qpzry9x8gf2tvdw0s3jn"]),
        ("der_pkcs8_80", f"key={der_pkcs8}", ["QUFBQUFBQUFBQUFB"]),
        ("der_ed25519", f"key={ed25519_der}", ["Q0NDQ0NDQ0NDQ0ND"]),
        ("http_userinfo_pct", f"https://user%3A{CANARY}%40extra@example.com/path", [CANARY]),
        ("at_slash_bare_pct_uri", f"https://{CANARY}/@example.com/path", [CANARY]),
        ("at_slash_bare_pct_uri2", f"https://user:{CANARY}%2Ffoo@example.com/path", [CANARY]),
        ("at_slash_bare_pct_uri3", f"{CANARY}/@example.com", [CANARY]),
        ("at_slash_bare_pct_uri4", f"https://user:{CANARY}@example.com%2Fpath", [CANARY]),
        ("at_slash_pct_localhost", f"https://{CANARY}%2F@localhost/path", [CANARY]),
        ("enc1", f"https%3A%2F%2Fuser%3A{CANARY}%40example.com%2Fpath", [CANARY]),
        ("enc2", f"https%253A%252F%252Fuser%253A{CANARY}%2540example.com%252Fpath", [CANARY]),
        ("enc2_mixed_colon_at1", f"https%253A%252F%252Fuser:{CANARY}%2540example.com", [CANARY]),
        ("enc2_mixed_colon_at2", f"https%253A%252F%252Fuser%253A{CANARY}@example.com", [CANARY]),
        ("enc2_mixed_colon_at3", f"https://user%3A{CANARY}%2540example.com", [CANARY]),
        ("enc2_mixed_colon_at4", f"https://user%253A{CANARY}%40example.com", [CANARY]),
        (
            "digest",
            f'Authorization: Digest username="alice", realm="test@host", nonce="{CANARY}", '
            f'uri="/", response="6629fae49393a05397450978507c4ef1"',
            [CANARY, "6629fae49393a05397450978507c4ef1", "alice"],
        ),
        (
            "digest_standalone",
            _join(
                'Digest username="alice", realm="test@host", nonce="',
                CANARY,
                '", uri="/", response="',
                "6629fae49393",
                "a05397450978507c4ef1",
                '", cnonce="CN',
                CANARY,
                '", opaque="OP',
                CANARY,
                '"',
            ),
            [CANARY, _join("6629fae49393", "a05397450978507c4ef1"), "alice", f"CN{CANARY}", f"OP{CANARY}"],
        ),
        (
            "digest_standalone_unq",
            _join(
                "Digest username=alice, nonce=",
                CANARY,
                ", response=",
                "6629fae49393",
                "a05397450978507c4ef1",
            ),
            [CANARY, _join("6629fae49393", "a05397450978507c4ef1"), "alice"],
        ),
        (
            "digest_standalone_enc1",
            _join(
                "Digest%20username%3D%22alice%22%2C%20nonce%3D%22",
                CANARY,
                "%22%2C%20response%3D%22",
                "6629fae49393",
                "a05397450978507c4ef1",
                "%22",
            ),
            [CANARY, _join("6629fae49393", "a05397450978507c4ef1"), "alice"],
        ),
        (
            "digest_standalone_esc",
            _join(
                '{"h":"Digest username=\\"alice\\", nonce=\\"',
                CANARY,
                '\\", response=\\"',
                "6629fae49393",
                "a05397450978507c4ef1",
                '\\""}',
            ),
            [CANARY, _join("6629fae49393", "a05397450978507c4ef1"), "alice"],
        ),
        (
            "digest_red_smug",
            _join("Digest username=[REDACTED] ", CANARY, ", nonce=", CANARY),
            [CANARY],
        ),
        (
            "der_b64_sec1",
            "key="
            + base64.b64encode(
                b"\x30\x77\x02\x01\x01\x04\x20"
                + b"\x44" * 32
                + b"\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04"
                + b"\x55" * 64
            ).decode("ascii"),
            ["RERERERERERERERE"],
        ),
        (
            "aws4_auth",
            f"Authorization: AWS4-HMAC-SHA256 Credential=AKIA/{CANARY}, SignedHeaders=host, Signature=deadbeef1234",
            [CANARY, "deadbeef1234"],
        ),
        ("aas_token", _join("tok=", "aas_et/", "AbCdEfGhIjKlMnOpQrStUvWx1234"), ["AbCdEfGhIjKlMnOpQrStUvWx1234"]),
    ]


def _webhook_probes() -> list[tuple[str, str, list[str]]]:
    return [
        ("discord_short_id", _join("https://discord.com/api/webhooks/1/", CANARY), [CANARY]),
        ("discord_22_id", _join("https://discord.com/api/v10/webhooks/1234567890123456789012/", CANARY), [CANARY]),
        ("discordapp_canary", _join("https://canary.discordapp.com/api/webhooks/99/", CANARY), [CANARY]),
        ("discord_pct", _join("https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F123%2F", CANARY), [CANARY]),
        ("slack_short", _join("https://hooks.slack.com/services/T1/B2/", CANARY), [CANARY]),
        ("slack_gov", _join("https://hooks.slack-gov.com/services/T12345678/B12345678/", CANARY), [CANARY]),
        ("slack_gov_short", _join("https://hooks.slack-gov.com/services/T1/B2/", CANARY), [CANARY]),
        ("slack_workflows", _join("https://hooks.slack.com/workflows/T1/A2/3/", CANARY), [CANARY]),
        (
            "teams",
            _join("https://contoso.webhook.office.com/webhookb2/", CANARY, "@tenant/IncomingWebhook/a/b"),
            [CANARY],
        ),
        (
            "teams_outlook_webhook",
            _join("https://outlook.office.com/webhook/", CANARY, "/IncomingWebhook/a/b"),
            [CANARY],
        ),
        (
            "teams_outlook_o365_webhook",
            _join("https://outlook.office365.com/webhook/", CANARY, "/IncomingWebhook/a/b"),
            [CANARY],
        ),
        (
            "teams_outlook_webhookb2",
            _join("https://outlook.office.com/webhookb2/", CANARY, "/IncomingWebhook/a/b"),
            [CANARY],
        ),
        (
            "teams_pct_outlook",
            _join("https%3A%2F%2Foutlook.office.com%2Fwebhook%2F", CANARY, "%40tenant"),
            [CANARY],
        ),
        (
            "teams_logic_azure",
            _join("https://prod-01.westus.logic.azure.com/workflows/", CANARY, "/triggers/manual/paths/invoke"),
            [CANARY],
        ),
        (
            "teams_powerplatform",
            _join(
                "https://env.api.powerplatform.com/powerautomate/automations/direct/workflows/",
                CANARY,
                "/triggers/manual",
            ),
            [CANARY],
        ),
        (
            "teams_microsoft_l_webhook",
            _join("https://teams.microsoft.com/l/webhook/", CANARY, "/IncomingWebhook/a/b"),
            [CANARY],
        ),
        ("telegram", _join("https://api.telegram.org/bot123456:", CANARY, "/sendMessage"), [CANARY]),
    ]


def _ovh_probes() -> list[tuple[str, str, list[str]]]:
    return [
        ("ovh_consumer_key", f"ovh_consumer_key={CANARY}", [CANARY]),
        ("ovh_cons_key_q", f'ovh_cons_key="{CANARY}"', [CANARY]),
        ("ovh_cons_key_sq", f"ovh_cons_key='{CANARY}'", [CANARY]),
        ("ovh_cons_key_query", f"https://api.ovh.com/1.0/me?ovh_cons_key={CANARY}&foo=1", [CANARY]),
        ("ovh_app_key", f"OVH_APP_KEY={CANARY}", [CANARY]),
        ("ovh_application_secret", f'{{"ovh_application_secret": "{CANARY}"}}', [CANARY]),
        ("ovh_hdr", f"X-Ovh-Consumer: {CANARY}", [CANARY]),
        (
            "ovh_sig_val",
            _join("sig ", "$1$", "0123456789abcdef0123456789abcdef01234567"),
            ["0123456789abcdef0123456789abcdef01234567"],
        ),
    ]


def _extra_probes() -> list[tuple[str, str, list[str]]]:
    return [
        ("red_smug_url_colon", f"https://[REDACTED]:{CANARY}@example.com/path", [CANARY]),
        ("red_smug_url_concat", f"https://[REDACTED]{CANARY}@example.com/path", [CANARY]),
        ("red_smug_url_at", f"https://[REDACTED]@{CANARY}@example.com/path", [CANARY]),
        ("red_smug_bearer", f"Authorization: Bearer [REDACTED]{CANARY}", [CANARY]),
        ("red_smug_kv", f"token=[REDACTED]{CANARY}", [CANARY]),
        ("red_smug_cookie", f"Cookie: a=[REDACTED]{CANARY}", [CANARY]),
        ("red_smug_cookie_semi", f"Cookie: [REDACTED]; a={CANARY}", [CANARY]),
        ("red_smug_json", f'{{"token":"[REDACTED]{CANARY}"}}', [CANARY]),
        ("enc1_bearer", _join("Authorization", "%3A%20", "Bearer%20", CANARY), [CANARY]),
        ("enc1_bearer_q", _join("h=", "Bearer%20", CANARY, "%20ok"), [CANARY]),
        ("enc2_bearer", _join("Authorization", "%253A%2520", "Bearer%2520", CANARY), [CANARY]),
        ("enc1_bearer_plus", _join("Authorization", "%3A+", "Bearer+", CANARY), [CANARY]),
        ("enc1_cookie", _join("Cookie", "%3A%20", "sid%3D", CANARY, "%3B%20b%3D2"), [CANARY]),
        ("enc2_cookie", _join("Cookie", "%253A%2520", "sid%253D", CANARY, "%253B%2520b%253D2"), [CANARY]),
        ("sc_auth_enc1_bearer_red_sp", _join("Authorization", "%3A%20", "Bearer%20", "[REDACTED] ", CANARY), [CANARY]),
        (
            "sc_auth_enc1_bearer_red_pct",
            _join("Authorization", "%3A%20", "Bearer%20", "[REDACTED]%20", CANARY),
            [CANARY],
        ),
        (
            "sc_auth_enc2_bearer_red_pct",
            _join("Authorization", "%253A%2520", "Bearer%2520", "[REDACTED]%2520", CANARY),
            [CANARY],
        ),
        ("red_smug_tok_sp", f"token=[REDACTED] {CANARY}", [CANARY]),
        ("red_smug_tok_sp_short", f"tok=[REDACTED] {CANARY}", [CANARY]),
        ("red_smug_tok_sp_consec", f"Authorization: Bearer [REDACTED] [REDACTED] {CANARY}", [CANARY]),
        ("red_smug_tok_sp_uri", f"https://[REDACTED] {CANARY}@example.com/path", [CANARY]),
        ("red_smug_tok_sp_uri_lc", "https://[REDACTED] secretpw@example.com/path", ["secretpw"]),
        ("red_smug_tok_sp_uri_user", f"https://user:[REDACTED] {CANARY}@example.com/path", [CANARY]),
        ("red_smug_at_slash", f"https://[REDACTED]@{CANARY}/path", [CANARY]),
        ("red_smug_at_slash_empty", f"https://[REDACTED]@/{CANARY}", [CANARY]),
        ("eq_dbl_slash_red_red_sp", f"url=//[REDACTED]:{CANARY}@example.com ok", [CANARY]),
        ("eq_dbl_slash_red_red_sp2", f"url=//{CANARY}:{CANARY}@example.com ok", [CANARY]),
        ("eq_dbl_slash_red_red_sp3", f"token=//{CANARY}/other ok", [CANARY]),
        ("eq_dbl_slash_red_red_sp4", f"url=//[REDACTED]:[REDACTED] {CANARY}@example.com", [CANARY]),
        ("eq_dbl_slash_red_red_sp5", f"url=//[REDACTED] [REDACTED] {CANARY}", [CANARY]),
        ("dbl_slash_eq_red_sp", f"//token={CANARY} ok", [CANARY]),
        ("dbl_slash_eq_red_sp2", f"https:////={CANARY}@example.com ok", [CANARY]),
        ("dbl_slash_eq_red_sp3", f"https://example.com//token={CANARY} ok", [CANARY]),
        ("dbl_slash_eq_red_sp4", f"//=[REDACTED] {CANARY}", [CANARY]),
        ("dbl_slash_eq_red_sp5", f"//=[REDACTED] [REDACTED] {CANARY}", [CANARY]),
        ("slash_only_pw_bare", f"{CANARY}:/@example.com", [CANARY]),
        ("slash_only_pw_url", f"https://{CANARY}:/@example.com", [CANARY]),
        ("slash_only_pw_url2", f"https://user:{CANARY}/@example.com", [CANARY]),
        ("red_at_bare_tok", f"https://[REDACTED]@{CANARY}@example.com", [CANARY]),
        ("red_at_bare_tok2", f"secret=[REDACTED]@{CANARY}", [CANARY]),
        ("red_at_bare_tok3", f"[REDACTED]@{CANARY}@example.com", [CANARY]),
        ("red_at_bare_tok4", f"[REDACTED]@{CANARY}", [CANARY]),
        ("red_at_bare_tok5", f"https://[REDACTED]@{CANARY}", [CANARY]),
        ("cli_bearer_dbl_slash_red_red", f"cli --bearer //[REDACTED]:[REDACTED] {CANARY}", [CANARY]),
        ("cli_bearer_dbl_slash_red_red2", f"Authorization: Bearer //[REDACTED]:[REDACTED] {CANARY}", [CANARY]),
        ("cli_u_attached", _join("curl ", "-u", "user:", CANARY, " ok"), [CANARY]),
        ("cli_u_attached_dq", _join("curl ", '-u"user:', CANARY, '" ok'), [CANARY]),
        ("cli_u_attached_sq", _join("curl ", "-u'user:", CANARY, "' ok"), [CANARY]),
        ("cli_u_attached_red_colon", _join("curl ", "-u[REDACTED]:", CANARY, " ok"), [CANARY]),
        ("cli_u_attached_red_at", _join("curl ", "-u[REDACTED]@", CANARY, " ok"), [CANARY]),
        ("at_slash_bare_uri", f"u@{CANARY}/example.com/p", [CANARY]),
        ("at_slash_bare_uri2", f"@{CANARY}/example.com/p", [CANARY]),
        ("at_slash_bare_uri3", f"x@{CANARY}/y", [CANARY]),
        ("at_slash_bare_uri_lc", "u@mysecret/host", ["mysecret"]),
        ("at_slash_bare_pct_uri", f"u%40{CANARY}%2Fexample.com/p", [CANARY]),
        ("at_slash_bare_pct_uri2", f"%40{CANARY}%2Fhost", [CANARY]),
        ("at_slash_bare_pct_uri3", f"u%2540{CANARY}%252Fhost", [CANARY]),
        ("json_esc_token", f'{{\\"token\\":\\"{CANARY}\\"}}', [CANARY]),
        ("json_esc_pw_quote", f'{{\\"password\\":\\"a\\\\\\"{CANARY}\\"}}', [CANARY]),
        ("json_esc_ovh", f'{{\\"ovh_consumer_key\\":\\"{CANARY}\\"}}', [CANARY]),
        ("json_esc_auth", f'{{\\"Authorization\\":\\"Bearer {CANARY}\\"}}', [CANARY]),
        ("json_esc_cookie", f'{{\\"Cookie\\":\\"sid={CANARY}; b=2\\"}}', [CANARY]),
        ("query_sig", f"https://example.com/dl?sig={CANARY}&ttl=60", [CANARY]),
        ("query_sig_amz", f"https://example.com/dl?X-Amz-Signature={CANARY}&X-Amz-Expires=60", [CANARY]),
        ("query_sig_enc", f"https%3A%2F%2Fexample.com%2Fdl%3Fsig%3D{CANARY}%26ttl%3D60", [CANARY]),
        ("query_sig_enc2", f"https%253A%252F%252Fexample.com%252Fdl%253Fsig%253D{CANARY}%2526ttl%253D60", [CANARY]),
        ("prose_auth_pw1", f"authenticated with password {CANARY}", [CANARY]),
        ("prose_auth_pw2", f"password is {CANARY}", [CANARY]),
        ("prose_auth_pw3", f"password was '{CANARY}'", [CANARY]),
        ("prose_auth_pw4", f'using password "{CANARY}"', [CANARY]),
        ("prose_auth_pw5", f"api key is {CANARY}", [CANARY]),
        ("prose_auth_pw6", f"secret is {CANARY}", [CANARY]),
    ]


_TRAIL_CLI: list[tuple[str, str, str, str]] = [
    (
        "curl_h_auth",
        _join("curl -H ", '"Authorization: ', "Bearer ", CANARY, '" https://example.com'),
        CANARY,
        "https://example.com",
    ),
    ("curl_u", _join("curl ", "-u ", "alice", ":", CANARY, " https://example.com"), CANARY, "https://example.com"),
    ("tc_plain", _join("curl ", "-u ", "user", ":", CANARY, " ok"), CANARY, "curl -u [REDACTED] ok"),
    ("tc_comma", _join("curl ", "-u ", "user", ":", CANARY, ", ok"), CANARY, "[REDACTED], ok"),
    ("tc_semi", _join("curl ", "-u ", "user", ":", CANARY, "; ok"), CANARY, "[REDACTED]; ok"),
    ("tc_dot", _join("curl ", "-u ", "user", ":", CANARY, ". ok"), CANARY, "[REDACTED]. ok"),
    ("tc_paren", _join("(curl ", "-u ", "user", ":", CANARY, ") ok"), CANARY, "[REDACTED]) ok"),
    ("tc_dq", _join("curl ", "-u ", '"user', ":", CANARY, '" ok'), CANARY, '"[REDACTED]" ok'),
    ("tc_sq", _join("curl ", "-u ", "'user", ":", CANARY, "' ok"), CANARY, "'[REDACTED]' ok"),
    ("curl_user_eq", _join("curl ", "--user=", "alice", ":", CANARY, " --silent"), CANARY, "--silent"),
    ("cli_token", f"cli --token {CANARY} --output out.json", CANARY, "--output out.json"),
    ("cli_token_eq_ok", f"cli --token={CANARY} ok", CANARY, "cli --token=[REDACTED] ok"),
    ("cli_pw_eq", f"cli --password={CANARY} --dry-run", CANARY, "--dry-run"),
    ("cli_api_key", f"cli --api-key {CANARY} --region us-east-1", CANARY, "--region us-east-1"),
    ("env_prefix", f"API_KEY={CANARY} cmd --arg val", CANARY, "cmd --arg val"),
]

_ANSI_PROBES: list[tuple[str, str]] = [
    ("sgr", "\x1b[31mred\x1b[0m"),
    ("sgr_truecolor", "\x1b[38;2;255;0;0mcolor\x1b[0m"),
    ("dec_priv", "\x1b[?25lhide"),
    ("csi_8bit", "\x9b31mred\x9b0m"),
    ("osc_bel", "\x1b]0;title\x07ok"),
    ("osc_st", "\x1b]0;title\x1b\\ok"),
    ("osc_8bit", "\x9d0;title\x9cok"),
    ("osc8_link", "\x1b]8;;https://evil.test\x07click\x1b]8;;\x07"),
    ("osc52", "\x1b]52;c;AAAA\x07ok"),
    ("dcs", "\x1bP+q41\x1b\\ok"),
    ("dcs_8bit", "\x90+q41\x9cok"),
    ("apc", "\x1b_G123\x1b\\ok"),
    ("apc_8bit", "\x9fG123\x9cok"),
    ("pm", "\x1b^msg\x1b\\ok"),
    ("sos", "\x1bXmsg\x1b\\ok"),
    ("iso2022_jis", "\x1b$Bhello\x1b(B"),
    ("iso2022_ksc", "\x1b$(Chello\x1b(B"),
    ("iso2022_utf8", "\x1b%Gok"),
    ("iso2022_so_si", "\x0ehello\x0f"),
    ("ss2_ss3", "\x1bNa\x1bOb\x8ec\x8fd"),
    ("zwsp", "a\u200bb"),
    ("bidi_alm", "a\u061cb"),
    ("bidi_rlo", "a\u202eb\u202cc"),
    ("bidi_lri", "a\u2066b\u2069c"),
    ("bom_wj", "\ufeffa\u2060b\u00adc"),
    ("lone_surrogate", "a\ud800b"),
]


def _pres_probes() -> list[tuple[str, str, str]]:
    spki_pub = base64.b64encode(
        b"\x30\x82\x01\x22\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" + b"\x42" * 60
    ).decode("ascii")
    return [
        ("hf_helper", "running hf_helper now", "hf_helper"),
        ("prose_bearer", "Bearer authentication is required for this endpoint", "Bearer authentication is required"),
        ("prose_tok", "The token is invalid or expired; please refresh", "The token is invalid or expired"),
        ("token_ttl", "config: token_ttl=3600 ok", "token_ttl=3600"),
        ("git_push_u", "git push -u origin master", "git push -u origin master"),
        ("pw_missing", "error: password is missing", "password is missing"),
        ("email_plain", "contact alice@example.com for help", "alice@example.com"),
        ("git_ssh", "git@github.com:org/repo.git", "git@github.com:org/repo.git"),
        ("spki_pubkey", f"key={spki_pub}", spki_pub[:24]),
        ("url_flag", "tool -url=https://example.com/ok", "tool -url=https://example.com/ok"),
        ("enc1_bearer_keep_ok", _join("Authorization", "%3A%20", "Bearer%20", CANARY, "%20ok"), "%20ok"),
        ("enc1_cookie_keep_other", _join("?h=", "Cookie%3A%20", "sid%3D", CANARY, "%26other=1"), "%26other=1"),
        (
            "digest_keep_realm",
            _join('Digest username="alice", realm="test@host", nonce="', CANARY, '", uri="/"'),
            'realm="test@host"',
        ),
        ("digest_prose", "Digest authentication is required", "Digest authentication is required"),
        ("digest_nonparam", "Digest foo=bar", "Digest foo=bar"),
        ("smug_keep_ok", f"token=[REDACTED] {CANARY} ok", "token=[REDACTED] ok"),
        ("smug_keep_url", "token=[REDACTED] https://example.com", "token=[REDACTED] https://example.com"),
        ("from_keep_email", "from: [REDACTED] alice@example.com", "alice@example.com"),
        ("medium_handle", "https://example.com/@alice/posts", "https://example.com/@alice/posts"),
        ("red_https_plain_host", "https://[REDACTED]@example.com/path", "https://[REDACTED]@example.com/path"),
        ("red_https_localhost", "https://[REDACTED]@localhost/path", "https://[REDACTED]@localhost/path"),
        ("red_https_port", "https://[REDACTED]@example.com:8080/path", "https://[REDACTED]@example.com:8080/path"),
        ("red_https_query", "https://[REDACTED]@example.com?a=1", "https://[REDACTED]@example.com?a=1"),
    ]


def test_sanitize_diagnostic_core_webhook_ovh_extra() -> None:
    all_groups = [
        ("core", _core_probes()),
        ("webhook", _webhook_probes()),
        ("ovh", _ovh_probes()),
        ("extra", _extra_probes()),
    ]
    for group_name, probes in all_groups:
        for name, inp, forbidden in probes:
            out = gplaycli.sanitize_diagnostic(inp)
            for secret in forbidden:
                assert secret not in out, f"{group_name}:{name} leaked {secret!r} in {out!r}"
            assert gplaycli.sanitize_diagnostic(out) == out, f"{group_name}:{name} not idempotent"


def test_sanitize_diagnostic_trail_cli_ansi_pres() -> None:
    for name, inp, forbidden, must_keep in _TRAIL_CLI:
        out = gplaycli.sanitize_diagnostic(inp)
        assert forbidden not in out, f"trail_cli:{name} leaked in {out!r}"
        assert must_keep in out, f"trail_cli:{name} dropped {must_keep!r}: {out!r}"
        assert gplaycli.sanitize_diagnostic(out) == out

    for name, inp in _ANSI_PROBES:
        out = gplaycli.sanitize_diagnostic(inp)
        bad = [c for c in out if ord(c) < 0x20 or ord(c) == 0x7F or unicodedata.category(c) in ("Cc", "Cf", "Cs")]
        assert not bad, f"ansi:{name} left control chars {bad!r} in {out!r}"
        assert gplaycli.sanitize_diagnostic(out) == out

    for name, inp, must_keep in _pres_probes():
        out = gplaycli.sanitize_diagnostic(inp)
        assert must_keep in out, f"pres:{name} altered {must_keep!r}: {out!r}"
        assert gplaycli.sanitize_diagnostic(out) == out


def test_sanitize_diagnostic_non_str_and_max_len() -> None:
    tok = _join("Bearer ", "AbCdEfGhIjKlMnOpQrStUvWx123456")
    assert "AbCdEfGhIjKlMnOpQrStUvWx123456" not in gplaycli.sanitize_diagnostic(f"Authorization: {tok}".encode())
    assert gplaycli.sanitize_diagnostic(b"\xffok") == "\ufffdok"
    assert gplaycli.sanitize_diagnostic("abcdef", max_len=5) == "ab..."
    assert gplaycli.sanitize_diagnostic("abcdef", max_len=2) == "ab"


def _median_runtime(payload: str) -> float:
    samples: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        gplaycli.sanitize_diagnostic(payload)
        samples.append(time.perf_counter() - t0)
    samples.sort()
    return samples[1]


def test_sanitize_diagnostic_linear_time() -> None:
    for payload in (
        "https://" + "/" * 50_000,
        "/" * 50_000 + "@example.com",
        "a@" * 25_000,
        "a:b@" * 12_500,
        "x=1 " * 25_000,
        "password=" + "a" * 100_000,
        "M" + "A" * 100_000,
        "https://" + "a@ " * 16_666,
        "//[REDACTED]:[REDACTED] " * 2_000,
        "token=[REDACTED] " * 3_000,
        "Digest " + "realm=a, " * 5_500,
        "https://" + "a." * 25_000 + "logic.azure.com/workflows/x",
        "curl -u " + "a" * 100_000,
        "x=[REDACTED] " + "a" * 50_000,
        "[REDACTED]@" + "a" * 50_000,
    ):
        assert _median_runtime(payload) < 0.30

    base = _median_runtime("https://" + "/" * 25_000)
    quad = _median_runtime("https://" + "/" * 100_000)
    assert quad < max(base * 8.0, 0.05)

    for prefix, unit, base_n, quad_n in (
        ("https://", "a@ ", 4_000, 16_000),
        ("", "//[REDACTED]:[REDACTED] ", 500, 2_000),
        ("Digest ", "realm=a, ", 1_250, 5_000),
    ):
        t_base = _median_runtime(prefix + unit * base_n)
        t_quad = _median_runtime(prefix + unit * quad_n)
        assert t_quad < max(t_base * 8.0, 0.05)


def test_executable_mode_and_contracts() -> None:
    mode = stat.S_IMODE(SCRIPT.stat().st_mode)
    assert mode == 0o755
    assert gplaycli.BREW_PYTHON == "/opt/homebrew/bin/python3"
    assert callable(gplaycli.vendor_dir)
    assert callable(gplaycli.main)


@pytest.mark.parametrize(
    "bad_py",
    [
        123,
        "   ",
        " /usr/bin/python3",
        "/usr/bin/python3 ",
        "a" * 5000,
        "/tmp/bad\x00py",
        "/tmp/bad\npy",
        "/tmp/bad\x1b[31mpy",
        "-c",
        "--version",
        "relative/python3",
        "not_python3",
    ],
)
def test_main_rejects_invalid_gplaycli_python(
    bad_py: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env = os.environ.copy()
    env["GPLAYCLI_PYTHON"] = bad_py
    monkeypatch.setattr(os, "environ", env)
    assert gplaycli.main(["--help"]) == 2
    err = capsys.readouterr().err
    assert "\x00" not in err and "\x1b" not in err


def test_main_rejects_missing_dir_and_nonexec_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "missing_py"
    subdir = tmp_path / "dir_py"
    subdir.mkdir()
    nonexec = tmp_path / "nonexec_py"
    nonexec.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    nonexec.chmod(0o644)

    for candidate in (missing, subdir, nonexec):
        env = os.environ.copy()
        env["GPLAYCLI_PYTHON"] = str(candidate)
        monkeypatch.setattr(os, "environ", env)
        assert gplaycli.main([]) == 2


def test_main_allows_symlink_python_and_empty_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    real_py = _make_fake_py(
        tmp_path,
        f'if [ "$1" = "-c" ]; then echo "{vendor}"; else echo "OK:$PYTHONPATH:$PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION"; fi\n',
    )
    link_py = tmp_path / "py_link"
    link_py.symlink_to(real_py)

    env = os.environ.copy()
    env["GPLAYCLI_PYTHON"] = str(link_py)
    monkeypatch.setattr(os, "environ", env)
    assert gplaycli.main(["--help"]) == 0

    resolved_which = shutil.which("python3")
    assert resolved_which is not None
    assert gplaycli._validate_python("python3") == resolved_which

    called: dict[str, Any] = {}

    def _fake_vendor(py: str) -> str:
        called["py"] = py
        return str(vendor)

    def _fake_call(cmd: list[str], env: dict[str, str] | None = None) -> int:
        called["cmd"] = cmd
        called["env"] = env
        return 0

    monkeypatch.setattr(gplaycli, "vendor_dir", _fake_vendor)
    monkeypatch.setattr(subprocess, "call", _fake_call)
    env_empty = os.environ.copy()
    env_empty["GPLAYCLI_PYTHON"] = ""
    env_empty["PYTHONPATH"] = "existing\x00path"
    monkeypatch.setattr(os, "environ", env_empty)
    assert gplaycli.main(["--flag"]) == 0
    assert called["env"]["PYTHONPATH"] == f"{vendor}:existingpath"
    assert called["env"]["PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION"] == "python"


def test_vendor_dir_passes_hardened_subprocess_kwargs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    seen: dict[str, Any] = {}

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout=f"{vendor}\n", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    assert gplaycli.vendor_dir(str(fake_py)) == str(vendor)
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert seen["kwargs"]["capture_output"] is True
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["errors"] == "replace"
    assert seen["kwargs"]["timeout"] == 30
    assert seen["kwargs"]["check"] is False


def test_vendor_dir_rejects_bad_outputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    real_dir = tmp_path / "real_vendor"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_vendor"
    sym_dir.symlink_to(real_dir)
    reg_file = tmp_path / "not_a_dir"
    reg_file.write_text("x", encoding="utf-8")

    bad_results = [
        subprocess.CompletedProcess([str(fake_py)], 1, stdout="", stderr=f"Authorization: Bearer {CANARY}\x1b[31m"),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="   \n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/a" * 3000 + "\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/bad\ufffdpath\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/bad\x00path\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/bad\npath\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/bad:path\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="relative/vendor\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/tmp/../vendor\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout=f"{sym_dir}\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout=f"{reg_file}\n", stderr=""),
    ]
    for res in bad_results:
        monkeypatch.setattr(subprocess, "run", lambda *args, _r=res, **kwargs: _r)
        with pytest.raises(RuntimeError) as exc_info:
            gplaycli.vendor_dir(str(fake_py))
        msg = str(exc_info.value)
        assert CANARY not in msg
        assert "\x1b" not in msg

    # Nonexistent absolute paths remain permitted for test_shell_libs.py compatibility.
    nonexistent = str(tmp_path / "does_not_exist_vendor")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, stdout=f"{nonexistent}\n", stderr=""),
    )
    assert gplaycli.vendor_dir(str(fake_py)) == nonexistent


@pytest.mark.parametrize(
    ("exc", "expected_rc"),
    [
        (FileNotFoundError(errno.ENOENT, _join("missing ", "Authorization: ", "Bearer ", CANARY, "\x1b[31m")), 127),
        (PermissionError(errno.EACCES, _join("denied ", "token=", CANARY)), 126),
        (OSError(errno.ENOEXEC, _join("bad format ", "https://", "u", ":", CANARY, "@example.com")), 126),
        (subprocess.TimeoutExpired(["py"], 30), 124),
        (RuntimeError(_join("boom ", "Authorization: ", "Bearer ", CANARY)), 1),
        (ValueError(_join("bad ", "token=", CANARY)), 1),
        (subprocess.SubprocessError(_join("sub err ", "ovh_consumer_key=", CANARY)), 1),
    ],
)
def test_main_guards_vendor_and_call_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc: Exception,
    expected_rc: int,
) -> None:
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    env = os.environ.copy()
    env["GPLAYCLI_PYTHON"] = str(fake_py)
    monkeypatch.setattr(os, "environ", env)

    def _raise(*args: Any, **kwargs: Any) -> Any:
        raise exc

    monkeypatch.setattr(gplaycli, "vendor_dir", _raise)
    assert gplaycli.main([]) == expected_rc
    assert CANARY not in capsys.readouterr().err

    monkeypatch.setattr(gplaycli, "vendor_dir", lambda _py: str(vendor))
    monkeypatch.setattr(subprocess, "call", _raise)
    assert gplaycli.main([]) == expected_rc
    assert CANARY not in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_argv",
    [
        "--help",
        b"--help",
        bytearray(b"--help"),
        memoryview(b"--help"),
        {"a": "b"},
        123,
        [1],
        ["ok", "bad\x00arg"],
    ],
)
def test_main_rejects_invalid_argv(bad_argv: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert gplaycli.main(bad_argv) == 2
    assert "\x00" not in capsys.readouterr().err


def test_vendor_dir_timeout_maps_to_124(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    env = os.environ.copy()
    env["GPLAYCLI_PYTHON"] = str(fake_py)
    monkeypatch.setattr(os, "environ", env)

    def _timeout(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired([str(fake_py)], 30, stderr=f"token={CANARY}")

    monkeypatch.setattr(subprocess, "run", _timeout)
    assert gplaycli.main([]) == 124
    assert CANARY not in capsys.readouterr().err


def test_main_preserves_keyboard_interrupt_exit_130(tmp_path: Path) -> None:
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    code = (
        "import os, runpy, subprocess, sys;"
        f"os.environ['GPLAYCLI_PYTHON'] = {str(fake_py)!r};"
        "subprocess.run = lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt());"
        f"runpy.run_path({str(SCRIPT)!r}, run_name='__main__')"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert res.returncode == 130
    assert "interrupted" in res.stderr
