"""Unit and adversarial security tests for control/tools/native-agent/grant_shizuku.py."""

from __future__ import annotations

import importlib.util
import runpy
import statistics
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "control" / "tools" / "native-agent" / "grant_shizuku.py"
LIB_DIR = str(ROOT / "control" / "lib")


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module(name: str = "grant_shizuku_test"):
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


grant_shizuku = _load_module("grant_shizuku")


class FakeShell:
    def __init__(
        self,
        target: object = "100.64.0.1:5555",
        *,
        uid: object = "10123",
        granted: object = False,
        sh_result: object = (0, ""),
        restart_result: object = (False, True),
    ) -> None:
        self.target = target
        self._uid = uid
        self._granted = granted
        self._sh_result = sh_result
        self._restart_result = restart_result
        self.calls: list[tuple[str, tuple[object, ...]]] = []

    def app_uid(self, pkg: str) -> object:
        self.calls.append(("app_uid", (pkg,)))
        if isinstance(self._uid, BaseException):
            raise self._uid
        return self._uid

    def is_permission_granted(self, pkg: str, perm: str) -> object:
        self.calls.append(("is_permission_granted", (pkg, perm)))
        if isinstance(self._granted, BaseException):
            raise self._granted
        return self._granted

    def sh(self, cmd: str) -> object:
        self.calls.append(("sh", (cmd,)))
        if isinstance(self._sh_result, BaseException):
            raise self._sh_result
        return self._sh_result

    def restart_shizuku_if_running(self) -> object:
        self.calls.append(("restart_shizuku_if_running", ()))
        if isinstance(self._restart_result, BaseException):
            raise self._restart_result
        return self._restart_result


def test_module_attributes_and_idempotent_sys_path() -> None:
    assert Path(grant_shizuku.REPO) == ROOT
    assert grant_shizuku.DEFAULT_PKG == "org.stayturgid.agent.debug"
    assert grant_shizuku.SHIZUKU_PERM == "moe.shizuku.manager.permission.API_V23"

    before = sys.path.count(LIB_DIR)
    _load_module("grant_shizuku_reload_a")
    _load_module("grant_shizuku_reload_b")
    after = sys.path.count(LIB_DIR)
    assert after == before


def test_happy_paths_and_quoting(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    shell = FakeShell(uid=10234, granted=False, sh_result=(0, ""), restart_result=(True, True))
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _target: shell)

    rc = grant_shizuku.main(["s24"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Shizuku: allowed org.stayturgid.agent.debug (uid=10234) on 100.64.0.1:5555 (restarted server)" in out
    sh_calls = [c for c in shell.calls if c[0] == "sh"]
    assert sh_calls == [("sh", ("pm grant org.stayturgid.agent.debug moe.shizuku.manager.permission.API_V23",))]

    already = FakeShell(target="usb-serial-1", uid="10123", granted=True)
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _target: already)
    assert grant_shizuku.main(("s24", "org.stayturgid.agent")) == 0
    assert "already granted on usb-serial-1" in capsys.readouterr().out
    assert not any(c[0] in ("sh", "restart_shizuku_if_running") for c in already.calls)

    no_restart = FakeShell(uid="10123", granted=False, sh_result=(0, ""), restart_result=(False, True))
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _target: no_restart)
    assert grant_shizuku.main(["s24", "com.example.app_1"]) == 0
    out = capsys.readouterr().out
    assert "(restarted server)" not in out
    assert "allowed com.example.app_1 (uid=10123)" in out


def test_shlex_quotes_permission(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    shell = FakeShell(uid="10123", granted=False, sh_result=(0, ""), restart_result=(False, True))
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _target: shell)
    monkeypatch.setattr(grant_shizuku, "SHIZUKU_PERM", "moe.shizuku.API;id")

    assert grant_shizuku.main(["s24"]) == 0
    _ = capsys.readouterr()
    sh_cmd = [c[1][0] for c in shell.calls if c[0] == "sh"][0]
    assert sh_cmd == "pm grant org.stayturgid.agent.debug 'moe.shizuku.API;id'"


@pytest.mark.parametrize(
    "bad_argv",
    [
        "s24",
        b"s24",
        bytearray(b"s24"),
        memoryview(b"s24"),
        {"target": "s24"},
        123,
        [],
        ["s24", "org.stayturgid.agent", "extra"],
        [None],
        [b"s24"],
        [""],
        [" "],
        ["s24\t1"],
        ["s24\n"],
        ["s24\x00"],
        ["s24\x1b[31m"],
        ["s24\u200b"],
        ["s24\u202e"],
        ["s24\ud800"],
        ["-s24"],
        ["--help"],
        ["s" * 260],
        ["s24", None],
        ["s24", ""],
        ["s24", " "],
        ["s24", "org.stayturgid.agent;id"],
        ["s24", "org.stayturgid.agent$(id)"],
        ["s24", "org.stayturgid.agent`id`"],
        ["s24", "org.stayturgid.agent\n"],
        ["s24", "org.stayturgid.agent\x00"],
        ["s24", "org.stayturgid.agent\u200b"],
        ["s24", "-org.stayturgid.agent"],
        ["s24", "singlelabel"],
        ["s24", "1org.stayturgid.agent"],
        ["s24", "org..agent"],
        ["s24", "org.agent."],
        ["s24", "org.ägent.debug"],
        ["s24", "a." + ("b" * 254)],
    ],
)
def test_invalid_argv_rejected_without_calling_shell(
    bad_argv: object,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    called = False

    def fail_shell(_target: str) -> object:
        nonlocal called
        called = True
        raise AssertionError("PrivShell must not be called for invalid argv")

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", fail_shell)
    assert grant_shizuku.main(bad_argv) == 2
    assert not called
    err = capsys.readouterr().err
    assert err
    assert "\x1b[" not in err
    assert "\u200b" not in err
    assert "\u202e" not in err


def test_invalid_argv_error_sanitizes_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_tok = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: FakeShell())
    assert grant_shizuku.main([_join("-", fake_tok)]) == 2
    err = capsys.readouterr().err
    assert fake_tok not in err
    assert "[REDACTED]" in err


class _BadMapping(Mapping[str, str]):
    def __getitem__(self, key: str) -> str:
        raise KeyError(key)

    def __iter__(self):
        return iter(())

    def __len__(self) -> int:
        return 0


def test_custom_mapping_and_bad_perm_rejected(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert grant_shizuku.main(_BadMapping()) == 2
    assert capsys.readouterr().err
    monkeypatch.setattr(grant_shizuku, "SHIZUKU_PERM", "bad\x00perm")
    assert grant_shizuku.main(["s24"]) == 2
    assert "invalid permission" in capsys.readouterr().err


@pytest.mark.parametrize(
    "exc",
    [
        OSError("io fail"),
        ValueError("bad value"),
        RuntimeError("boom"),
        TypeError("wrong type"),
        subprocess.SubprocessError("sub fail"),
    ],
)
def test_shell_exceptions_handled_and_sanitized(
    exc: Exception,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_tok = _join("gh", "p_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2")
    typed_exc = type(exc)(_join(str(exc), " ", fake_tok, "\x1b[31m"))

    def init_fail(_target: str) -> object:
        raise typed_exc

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", init_fail)
    assert grant_shizuku.main(["s24"]) == 1
    err = capsys.readouterr().err
    assert fake_tok not in err and "\x1b[" not in err

    for field in ("uid", "granted", "sh_result"):
        kwargs = {field: typed_exc}
        monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t, kw=kwargs: FakeShell(**kw))
        assert grant_shizuku.main(["s24"]) == 1
        err = capsys.readouterr().err
        assert fake_tok not in err and "\x1b[" not in err

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: FakeShell(restart_result=typed_exc))
    assert grant_shizuku.main(["s24"]) == 1
    out = capsys.readouterr().out
    assert "WARN:" in out and fake_tok not in out and "\x1b[" not in out


@pytest.mark.parametrize(
    "bad_uid",
    [None, "", 0, -1, True, False, "0", "-5", "10123\n", "10123\x00", " 10123", "١٢٣", 10**25, 10.5, "notnum"],
)
def test_malformed_uid_rejected(
    bad_uid: object,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: FakeShell(uid=bad_uid))
    assert grant_shizuku.main(["s24"]) == 1
    assert "could not resolve uid" in capsys.readouterr().err


def test_malformed_return_shapes_and_target_sanitization(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_tok = _join("npm_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4")

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: None)
    assert grant_shizuku.main(["s24"]) == 1
    assert "failed to initialize shell" in capsys.readouterr().err

    for bad_granted in (1, 0, "true", None, (True,)):
        monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t, bg=bad_granted: FakeShell(granted=bg))
        assert grant_shizuku.main(["s24"]) == 1
        assert "malformed permission status" in capsys.readouterr().err

    for bad_sh in (None, [0, ""], (0,), (0, "", "x"), (True, ""), ("0", ""), (1, {"k": "v"})):
        monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t, bs=bad_sh: FakeShell(sh_result=bs))
        assert grant_shizuku.main(["s24"]) == 1
        assert "malformed" in capsys.readouterr().err

    monkeypatch.setattr(
        grant_shizuku.dev,
        "PrivShell",
        lambda _t: FakeShell(sh_result=(1, _join("boom ", fake_tok, "\x1b[31m"))),
    )
    assert grant_shizuku.main(["s24"]) == 1
    err = capsys.readouterr().err
    assert fake_tok not in err and "\x1b[" not in err and "[REDACTED]" in err

    for bad_restart in (None, [False, True], (False,), (1, True), (False, "yes"), (True, False)):
        monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t, br=bad_restart: FakeShell(restart_result=br))
        assert grant_shizuku.main(["s24"]) == 1
        assert "WARN:" in capsys.readouterr().out

    class RaisingTargetShell(FakeShell):
        @property
        def target(self) -> object:
            raise RuntimeError(fake_tok)

        @target.setter
        def target(self, _value: object) -> None:
            return

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: RaisingTargetShell(granted=True))
    assert grant_shizuku.main(["s24"]) == 0
    assert "already granted on s24" in capsys.readouterr().out

    monkeypatch.setattr(
        grant_shizuku.dev,
        "PrivShell",
        lambda _t: FakeShell(target=_join("dev ", fake_tok, "\u202e"), granted=True),
    )
    assert grant_shizuku.main(["s24"]) == 0
    out = capsys.readouterr().out
    assert fake_tok not in out and "\u202e" not in out and "[REDACTED]" in out


def test_keyboard_interrupt_in_main_exits_130(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import stayturgid_device as dev_mod

    def raise_interrupt(_target: str) -> object:
        raise KeyboardInterrupt()

    monkeypatch.setattr(dev_mod, "PrivShell", raise_interrupt)
    monkeypatch.setattr(sys, "argv", [str(MODULE_PATH), "s24"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(MODULE_PATH), run_name="__main__")
    assert excinfo.value.code == 130
    assert capsys.readouterr().err == "interrupted\n"


def _build_ansi_probes() -> list[tuple[str, str]]:
    return [
        ("sgr_basic", "\x1b[31mred\x1b[0m"),
        ("sgr_256", "\x1b[38;5;196mhot\x1b[0m"),
        ("sgr_truecolor", "\x1b[38;2;10;20;30mrgb\x1b[0m"),
        ("cursor_move", "\x1b[12;34Hok"),
        ("erase_display", "\x1b[2Jok"),
        ("bracketed_paste", "\x1b[?2004hok\x1b[?2004l"),
        ("csi_unterm", "ok\x1b[31"),
        ("csi_8bit", "\x9b31mok\x9b0m"),
        ("charset_b", "\x1b(Bok"),
        ("charset_0", "\x1b)0ok"),
        ("decaln", "\x1b#8ok"),
        ("deckpam", "\x1b=ok\x1b>"),
        ("save_restore", "\x1b7ok\x1b8"),
        ("ris", "\x1bcok"),
        ("osc_bel", "ok\x1b]0;evil-title\x07after"),
        ("osc_st7", "ok\x1b]0;evil-title\x1b\\after"),
        ("osc_8_link", "ok\x1b]8;;https://evil.invalid\x1b\\click\x1b]8;;\x1b\\"),
        ("osc_unterm", "ok\x1b]0;evil-unterm"),
        ("dcs_st7", "ok\x1bP1$r0m\x1b\\after"),
        ("apc_st7", "ok\x1b_Gi=1;AAAA\x1b\\after"),
        ("pm_st7", "ok\x1b^private\x1b\\after"),
        ("sos_st7", "ok\x1bXsos\x1b\\after"),
        ("c1_osc_dcs_apc_st8", "ok\x9d0;t\x9c\x901$r\x9c\x9fa\x9c\x9ep\x9c\x98s\x9cafter"),
        ("zwsp_bidi_c0_c1_del", "a\u200bb\u200cc\u200dd\ufeffe\u202ef\u2066g\u2069h\u200ei\u200fj\x00\x08\x7f\x85k"),
        ("lone_surrogate", "ok\ud800\udfffafter"),
    ]


def test_ansi_control_invisible_25_of_25_and_interleaved_secret() -> None:
    probes = _build_ansi_probes()
    assert len(probes) == 25
    forbidden = ("\x1b", "\x9b", "\x9d", "\x90", "\x9f", "\x9e", "\x98", "\x9c", "\x00", "\x07", "\x08", "\x7f", "\x85")
    forbidden_u = (
        "\u200b",
        "\u200c",
        "\u200d",
        "\ufeff",
        "\u202e",
        "\u2066",
        "\u2069",
        "\u200e",
        "\u200f",
        "\ud800",
        "\udfff",
    )
    for name, raw in probes:
        cleaned = grant_shizuku.sanitize_diagnostic(raw)
        assert not any(ch in cleaned for ch in forbidden), name
        assert not any(ch in cleaned for ch in forbidden_u), name
        assert "evil-title" not in cleaned and "evil-unterm" not in cleaned, name
        assert grant_shizuku.sanitize_diagnostic(cleaned) == cleaned, f"idem:{name}"

    split_tok = _join("gh", "\x1b[31m", "\u200b", "p_", "1234567890", "abcdefghij", "KLMNOPQRST", "123456")
    out = grant_shizuku.sanitize_diagnostic(_join("err ", split_tok))
    assert "1234567890" not in out
    assert "[REDACTED]" in out


def test_preservation_9_of_9() -> None:
    cases = [
        ("prose_bearer", _join("Bea", "rer authentication is required")),
        ("prose_tok", "token expired before refresh"),
        ("token_ttl", "token_ttl=3600 token_expires_in=120 max_tokens=1024 token_type=bearer"),
        ("git_push_u", "git push -u origin main"),
        (
            "shizuku_allowed",
            "Shizuku: allowed org.stayturgid.agent.debug (uid=10123) on 100.64.0.1:5555 (restarted server)",
        ),
        ("shizuku_already", "Shizuku: org.stayturgid.agent.debug (uid=10123) already granted on s24"),
        (
            "pm_grant_err",
            "ERROR: pm grant org.stayturgid.agent.debug moe.shizuku.manager.permission.API_V23 failed: SecurityException: nope",
        ),
        ("plain_url", "https://github.com/frdminc/stayturgid/pull/123"),
        ("ssh_scp_email", "git@github.com:frdminc/stayturgid.git ssh://git@github.com/org/repo.git alice@example.com"),
    ]
    assert len(cases) == 9
    for name, text in cases:
        out = grant_shizuku.sanitize_diagnostic(text)
        assert out == text, f"{name}: {out!r}"
        assert grant_shizuku.sanitize_diagnostic(out) == out, f"idem:{name}"


def test_secret_redaction_and_idempotency_all_categories() -> None:
    def _mk_secret_pair() -> list[tuple[str, str, str]]:
        sec = _join("S3cr", "3tVal", "9876")
        sec2 = _join("Z9y8", "X7w6V", "5432")
        ovh_hex = _join("0123456789", "abcdef0123", "456789abcd", "ef01234567")
        b64_line = _join("QUFBQUFBQUFB", "QUFBQUFBQUFB", "QUFBQUFBQUFB", "QUFBQUFBQQ==")
        der_79 = _join("MII", "A" * 76)
        assert len(der_79) == 79
        assert grant_shizuku.sanitize_diagnostic(der_79) == der_79

        cases: list[tuple[str, str, str]] = [
            # trail_cli (7/7)
            ("trail_cli_pw", _join("tool --", "pass", "word ", sec), sec),
            ("trail_cli_tok_eq", _join("tool --", "tok", "en=", sec), sec),
            ("trail_cli_apikey", _join("tool --api-", "key ", sec), sec),
            ("trail_cli_client_sec", _join("tool --client-", "sec", 'ret "', sec, ' extra"'), sec),
            ("trail_cli_curl_u", _join("cu", "rl -u alice:", sec, " https://example.com"), sec),
            ("trail_cli_sshpass_mysql", _join("ssh", "pass -p ", sec, "; my", "sql -u root -p", sec2), sec),
            ("trail_cli_openssl_redis", _join("open", "ssl rsa -pass pass:", sec, "; redis-cli -a ", sec2), sec2),
            # OVH (3/3)
            ("ovh_ck_env", _join("OVH_CONSUMER_", "KEY=", sec, " consumer", "Key=", sec2), sec),
            ("ovh_app_sec", _join("ovh_app_", "sec", "ret=", sec, " application", "Secret=", sec2), sec),
            ("ovh_sig", _join("ovh_", "sig=$1$", ovh_hex), ovh_hex),
            ("ovh_sig_standalone", _join("sig ", "$1$", ovh_hex), ovh_hex),
            # age_secret {20,}
            (
                "age_20",
                _join("AGE-SECRET-", "KEY-1", "qpzry9x", "8gf2tvd", "w0s3jn"),
                _join("qpzry9x", "8gf2tvd", "w0s3jn"),
            ),
            (
                "age_58",
                _join(
                    "age-secret-",
                    "key-1",
                    "qpzry9x",
                    "8gf2tvd",
                    "w0s3jn54",
                    "khce6mua7l",
                    "qpzry9x",
                    "8gf2tvd",
                    "w0s3jn54",
                    "khce",
                ),
                _join("54khce", "6mua7l"),
            ),
            # discord_short_id / discord_rel_short [0-9]{1,22}
            ("discord_short_id", _join("https://discord.com/api/web", "hooks/7/", sec), sec),
            ("discord_22_id", _join("https://ptb.discord.com/api/v10/web", "hooks/", "1" * 22, "/", sec), sec),
            ("discord_rel_short", _join("/api/web", "hooks/42/", sec), sec),
            ("discord_rel_bare", _join("web", "hooks/9/", sec), sec),
            # Slack short / gov webhooks
            ("slack_short", _join("https://hooks.slack.com/ser", "vices/T1/B2/", sec), sec),
            ("slack_gov", _join("https://hooks.slack-gov.com/ser", "vices/T12/B34/", sec), sec),
            ("slack_gov_wf", _join("https://hooks.slack-gov.com/work", "flows/T1/W2/", sec), sec),
            ("slack_rel", _join("/ser", "vices/T9/B8/", sec), sec),
            # Headerless escaped PPK (3 variants + MAC-only)
            (
                "ppk_full_esc",
                _join(
                    "PuTTY-User-Key-",
                    "File-2: ssh-rsa\\nPublic-Lines: 1\\n",
                    b64_line,
                    "\\nPrivate-Lines: 1\\n",
                    b64_line,
                    "\\nPrivate-MAC: ",
                    ovh_hex,
                ),
                b64_line,
            ),
            (
                "ppk_hdrless_pub",
                _join("Public-Lines: 1\\n", b64_line, "\\nPrivate-Lines: 1\\n", b64_line, "\\nPrivate-MAC: ", ovh_hex),
                b64_line,
            ),
            (
                "ppk_hdrless_priv_rn",
                _join("Private-Lines: 1\\r\\n", b64_line, "\\r\\nPrivate-MAC: ", ovh_hex),
                b64_line,
            ),
            ("ppk_hdrless_dbl_esc", _join("Private-Lines: 1\\\\n", b64_line), b64_line),
            ("ppk_mac_only", _join("err Private-MAC: ", ovh_hex), ovh_hex),
            # DER PKCS#8 (>=80)
            ("der_80", _join("MII", "B" * 77), _join("MII", "B" * 77)),
            ("der_migh", _join("MIGH", "C" * 80), _join("MIGH", "C" * 80)),
            ("der_mc4", _join("MC4CAQ", "D" * 74), _join("MC4CAQ", "D" * 74)),
            ("der_wrapped", _join("MII", "E" * 61, "\\n", "F" * 16), _join("F" * 16)),
            ("der_hex", _join("308204", "020100", "ab" * 36), "ab" * 20),
            # http_userinfo_pct & at_slash_bare_pct_uri
            ("http_userinfo_pct", _join("https://alice:", "p%40ss%2Fw0rd", "@example.com/api"), "p%40ss%2Fw0rd"),
            ("http_userinfo_scope", _join("https://alice:", "p%40ss", "@registry.npmjs.org/@scope/pkg"), "p%40ss"),
            ("http_slash_in_pass", _join("http://u:p/", sec, "@example.com/p"), sec),
            ("at_slash_bare_pct", _join("tok%2F", sec, "@example.com/path"), sec),
            ("bare_user_pass_pct", _join("alice:p%40ss", sec, "@example.com/path"), sec),
            ("schemerel_pct", _join("//tok%2F", sec, "@example.com/path"), sec),
            ("scheme_user_only_pct", _join("https://tok%2F", sec, "@example.com/path"), sec),
            # enc1 / enc2 / vault / SOPS / Ansible / pct KV
            ("enc1", _join("enc", "1:", sec), sec),
            ("enc2", _join("enc", "2:", sec), sec),
            ("enc_v2", _join("enc:v", "2:", sec), sec),
            ("enc_dollar", _join("$enc", "1$", sec), sec),
            ("enc_sops", _join("ENC[AES256_GCM,data:", sec, "]"), sec),
            ("enc_jasypt", _join("ENC(", sec, "AAAA)"), sec),
            ("enc_vault", _join("vault:v1:", sec), sec),
            ("enc_ansible", _join("$ANSIBLE_", "VAULT;1.1;AES256\\n", ovh_hex), ovh_hex),
            ("enc_pct_kv", _join("tok", "en%3D", sec, "%26next%3D1"), sec),
            ("enc_pct_hdr", _join("Author", "ization%3A%20Bea", "rer%20", sec), sec),
            ("kv_bracketed", _join("[to", "ken=", sec, "]"), sec),
            ("kv_redacted_concat", _join("to", "ken=[REDACTED]", sec), sec),
            # digest / digest_standalone
            (
                "digest_hdr",
                _join("Author", "ization: Digest user", 'name="bob", nonce="n123", response="', ovh_hex, '"'),
                ovh_hex,
            ),
            (
                "digest_json_esc",
                _join(
                    '{"Author',
                    'ization": "Digest user',
                    'name=\\"bob\\", nonce=\\"',
                    sec,
                    '\\", response=\\"',
                    ovh_hex,
                    '\\""}',
                ),
                ovh_hex,
            ),
            ("digest_www", _join('WWW-Authenticate: Digest realm="r", nonce="', sec, '", opaque="', sec2, '"'), sec),
            (
                "digest_standalone",
                _join("Digest user", 'name="bob", nonce="', sec, '", response="', ovh_hex, '"'),
                ovh_hex,
            ),
            ("digest_bare", _join("Digest ", ovh_hex), ovh_hex),
            (
                "ppk_v3_dbl_esc",
                _join(
                    "PuTTY-User-Key-",
                    "File-3: ssh-ed25519\\\\nEncryption: aes256-cbc\\\\nKey-Derivation: Argon2id\\\\nArgon2-Salt: ",
                    ovh_hex,
                    "\\\\nPublic-Lines: 1\\\\n",
                    b64_line,
                    "\\\\nPrivate-Lines: 1\\\\n",
                    b64_line,
                    "\\\\nPrivate-MAC: ",
                    ovh_hex,
                ),
                b64_line,
            ),
            # PEM block
            (
                "pem_rsa",
                _join("-----BEG", "IN PRIVATE KEY-----\\n", b64_line, "\\n-----E", "ND PRIVATE KEY-----"),
                b64_line,
            ),
            # Auth headers & cookie
            ("auth_bearer", _join("Author", "ization: Bea", "rer ", sec), sec),
            ("auth_basic", _join("Author", "ization: Bas", "ic ", "dXNlcjpwYXNz"), "dXNlcjpwYXNz"),
            ("cookie_hdr", _join("Coo", "kie: sid=", sec, "; other=", sec2), sec),
            # 30+ extra token formats
            ("tok_gh_classic", _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"), "a1B2c3D4e5F6"),
            ("tok_gh_pat", _join("github_", "pat_", "11ABCDEFG01234567890_abcdef123456"), "11ABCDEFG0123456"),
            ("tok_gh_pct", _join("gh", "p%5F", "a1B2c3D4e5F6g7H8i9J0k1L2m3"), "a1B2c3D4e5F6"),
            ("tok_gitlab", _join("gl", "pat-", "AbCdEfGhIjKlMnOpQrSt"), "AbCdEfGhIjKl"),
            ("tok_aws_akia", _join("AK", "IA", "IOSFODNN7EXAMPLE"), "IOSFODNN7EXAMPLE"),
            ("tok_aws_a3t", _join("A3", "T0", "1234567890ABCDEF"), "1234567890ABCDEF"),
            ("tok_gcp_aiza", _join("AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2"), "SyA1b2C3d4E5"),
            ("tok_gcp_ya29", _join("ya", "29.", "a0AfH6SMA1b2C3d4E5f6"), "a0AfH6SMA1b2"),
            ("tok_gcp_gocspx", _join("GOCS", "PX-", "AbCdEf1234567890GhIj"), "AbCdEf123456"),
            ("tok_gcp_refresh", _join("1/", "/", "0eAbCdEf1234567890GhIjKl"), "0eAbCdEf123456"),
            ("tok_slack_xoxb", _join("xo", "xb-", "123456-789012-abcdef"), "789012-abcdef"),
            ("tok_slack_xoxe", _join("xo", "xe.xoxp-", "1-abcdef1234567890"), "abcdef1234567890"),
            (
                "tok_discord_bot",
                _join("OTk", "1234567890123456789012.AbCdEf.", "12345678901234567890123456789"),
                "12345678901234567890123456789",
            ),
            ("tok_discord_mfa", _join("mf", "a.", "a1B2c3D4e5F6g7H8i9J0k1"), "a1B2c3D4e5F6"),
            ("tok_openai", _join("sk-", "proj-", "a1B2c3D4e5F6g7H8i9J0"), "a1B2c3D4e5F6"),
            ("tok_anthropic", _join("sk-", "ant-api03-", "a1B2c3", "D4e5F6", "g7H8i9J0"), _join("a1B2c3", "D4e5F6")),
            ("tok_sk_pct", _join("sk%2D", "a1B2c3", "D4e5F6", "g7H8i9J0"), _join("a1B2c3", "D4e5F6")),
            ("tok_stripe", _join("sk_", "live_", "1234567890abcdefghij"), "1234567890abcdef"),
            ("tok_whsec", _join("wh", "sec_", "1234567890abcdefghij"), "1234567890abcdef"),
            ("tok_hf", _join("hf", "_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_pypi", _join("py", "pi-", "AgEIcHlwaS5vcmcCJD12345678"), "AgEIcHlwaS5vcmc"),
            ("tok_npm", _join("np", "m_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_rubygems", _join("ruby", "gems_", ovh_hex), ovh_hex),
            ("tok_atlassian", _join("ATATT", "3x", "FfGF0a1B2c3D4e5F6g7H8i9"), "FfGF0a1B2c3D4"),
            ("tok_doppler", _join("dp.", "pt.", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_linear", _join("lin_", "api_", "a1B2c3", "D4e5F6", "g7H8i9", "J0k1L2"), _join("a1B2c3", "D4e5F6")),
            ("tok_notion", _join("nt", "n_", "1234567890abcdefghij123456"), "1234567890abcdef"),
            ("tok_vercel", _join("vc", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_netlify", _join("nf", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_supabase", _join("sb", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_cloudflare", _join("cf", "ut_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_digitalocean", _join("do", "p_v1_", ovh_hex), ovh_hex),
            ("tok_grafana", _join("gl", "c_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_sentry", _join("snt", "rys_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_figma", _join("fig", "d_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_sendgrid", _join("SG.", "a1B2c3D4e5F6g7H8", ".1234567890abcdefghij12"), "1234567890abcdef"),
            ("tok_mailgun", _join("ke", "y-", "0123456789abcdef0123456789abcdef"), "0123456789abcdef0123456789abcdef"),
            (
                "tok_shopify",
                _join("sh", "pat_", "0123456789abcdef0123456789abcdef"),
                "0123456789abcdef0123456789abcdef",
            ),
            ("tok_telegram", _join("12345678", ":AA", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"), "a1B2c3D4e5F6"),
            ("tok_tailscale", _join("ts", "key-", "auth-", "k1234", "56789", "0ab"), _join("k1234", "56789", "0ab")),
            ("tok_vault", _join("hv", "s.", "a1B2c3D4e5F6g7H8i9J0"), "a1B2c3D4e5F6"),
            ("tok_groq", _join("gs", "k_", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            ("tok_xai", _join("xa", "i-", "a1B2c3D4e5F6g7H8i9J0k1L2"), "a1B2c3D4e5F6"),
            (
                "tok_jwt",
                _join("eyJ", "hbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0In0.", "SflKxwRJSMeKKF2QT4fwpMeJf36"),
                "SflKxwRJSMeKKF2",
            ),
            ("tok_fernet", _join("gAAA", "AAB", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"), "a1B2c3D4e5F6"),
        ]
        return cases

    for name, raw, leak in _mk_secret_pair():
        once = grant_shizuku.sanitize_diagnostic(raw)
        twice = grant_shizuku.sanitize_diagnostic(once)
        assert leak not in once, f"leak:{name}: {once!r}"
        assert "[REDACTED]" in once, f"missing_marker:{name}: {once!r}"
        assert twice == once, f"idem:{name}: {once!r} != {twice!r}"

    # Verify scope preserved in npm registry URL and truncation avoids splitting [REDACTED].
    scoped = _join("https://alice:", "p%40ss", "@registry.npmjs.org/@scope/pkg")
    assert grant_shizuku.sanitize_diagnostic(scoped).endswith("/@scope/pkg")
    long_msg = _join("a" * 505, _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"))
    trunc = grant_shizuku.sanitize_diagnostic(long_msg)
    assert len(trunc) <= grant_shizuku.MAX_DIAG_LEN
    assert grant_shizuku.sanitize_diagnostic(trunc) == trunc


def test_wave2_core_extra_crlf_trail_and_preservation_regressions() -> None:
    sec = _join("S3cr", "3tVal", "9876X")
    sec2 = _join("Z9y8", "X7w6V", "5432Q")
    hash_hex = _join("0123456789", "abcdef0123", "456789abcd", "ef01234567")

    leak_cases = [
        # 3 core leaks: ppk_hash_only, enc1_https_at, enc2_https_at (+ mixed variants)
        ("ppk_hash_only", _join("Private-", "Hash: ", hash_hex), hash_hex),
        ("ppk_hash_eq", _join("private-", "hash=", hash_hex), hash_hex),
        ("ppk_hash_json_esc", _join('{\\"Private-', 'Hash\\":\\"', hash_hex, '\\"}'), hash_hex),
        ("enc1_https_at", _join("ht", "tps%3A%2F%2Fuser%3A", sec, "%40example.com%2Fp"), sec),
        ("enc1_https_at_nouser", _join("ht", "tps%3A%2F%2F", sec, "%40example.com%2Fp"), sec),
        ("enc1_https_colon_at", _join("ht", "tps%3A%2F%2Fuser:", sec, "@example.com/p"), sec),
        ("enc2_https_at", _join("ht", "tps%253A%252F%252Fuser%253A", sec, "%2540example.com%252Fp"), sec),
        ("enc2_https_at_nouser", _join("ht", "tps%253A%252F%252F", sec, "%2540example.com%252Fp"), sec),
        ("enc2_https_colon_at", _join("ht", "tps%253A%252F%252Fuser:", sec, "@example.com/p"), sec),
        # 21 extra leaks
        ("red_smug_tok_sp", _join("tok", "en=[REDACTED] ", sec), sec),
        ("red_smug_tok_sp_uri", _join("ht", "tps://[REDACTED] ", sec, "@example.com/p"), sec),
        ("red_smug_tok_sp_uri_enc", _join("ht", "tps%3A%2F%2F[REDACTED] ", sec, "%40example.com%2Fp"), sec),
        ("red_smug_slash", _join("ht", "tps://[REDACTED]/", sec, "/[REDACTED]@example.com/p"), sec),
        ("red_smug_at_slash", _join("ht", "tps://[REDACTED]@", sec, "/p"), sec),
        ("red_smug_pct_slash", _join("ht", "tps://[REDACTED]%2F", sec, "/x@example.com/p"), sec),
        ("red_smug_pct_slash_enc", _join("ht", "tps%3A%2F%2F[REDACTED]%2F", sec, "%40example.com%2Fp"), sec),
        ("eq_dbl_slash_red_red_sp", _join("=//[REDACTED] [REDACTED] ", sec, "@example.com/p"), sec),
        ("dbl_slash_eq_red_sp", _join("//= [REDACTED] ", sec, "@example.com/p"), sec),
        ("slash_only_pw_bare", _join("/", sec, "@example.com/p"), sec),
        ("slash_only_pw_bare_colon2", _join("/:", sec, "@example.com/p"), sec),
        ("slash_only_pw_bare_colon2_seg", _join("/", sec, ":/x@example.com/p"), sec),
        ("slash_only_pw_bare_colon2_pre", _join("u:/", sec, "@example.com/p"), sec),
        ("slash_only_pw_bare_colon2_up", _join("u:p/", sec, "@example.com/p"), sec),
        ("slash_only_pw_bare_triple", _join("///", sec, "@example.com/p"), sec),
        ("red_at_bare_tok", _join("[REDACTED]@", sec), sec),
        ("red_at_bare_tok_pct", _join("[REDACTED]%40", sec), sec),
        ("cli_bearer_dbl_slash_red_red", _join("--bea", "rer //[REDACTED] [REDACTED] ", sec, "@example.com/p"), sec),
        ("cli_bearer_dbl_slash_red_red_noat", _join("--bea", "rer //[REDACTED] [REDACTED] ", sec), sec),
        ("at_slash_bare_uri", _join("ht", "tps://example.com/", sec, "@/p"), sec),
        ("at_slash_bare_uri_after", _join("ht", "tps://example.com/@/", sec), sec),
        ("at_slash_bare_uri_both", _join("ht", "tps://example.com/", sec, "@/", sec2), sec2),
        ("at_slash_bare_pct_uri", _join("ht", "tps://example.com/", sec, "%40%2fp"), sec),
        ("at_slash_bare_pct_uri_after", _join("ht", "tps://example.com/%40%2f", sec), sec),
        ("at_slash_bare_pct_uri_dbl", _join("ht", "tps://example.com/", sec, "%2540%252fp"), sec),
        ("at_slash_bare_raw", _join(sec, "@/p"), sec),
        ("at_slash_bare_raw_after", _join("@/", sec), sec),
        ("at_slash_bare_raw_pct", _join(sec, "%40%2fp"), sec),
        ("json_esc_token", _join('{\\"to', 'ken\\":\\"', sec, '\\"}'), sec),
        ("json_esc_token_nested", _join('{\\"to', 'ken\\":\\"a\\\\\\"', sec, '\\"}'), sec),
        ("json_esc_token_unclosed", _join('{\\"to', 'ken\\":\\"', sec), sec),
        ("json_esc_pw", _join('{\\"pass', 'word\\":\\"', sec, '\\"}'), sec),
        ("json_esc_auth", _join('{\\"Author', 'ization\\":\\"Bea', "rer ", sec, '\\"}'), sec),
        ("query_tok", _join("ht", "tps://example.com/f?to", "ken=", sec, "&ok=1"), sec),
        ("query_tok_short", _join("ht", "tps://example.com/f?t", "ok=", sec, "&ok=1"), sec),
        ("query_tok_url_kv", _join("url=ht", "tps://example.com/f?to", "ken=", sec, "&ok=1"), sec),
        ("query_tok_enc2", _join("ht", "tps://example.com/f%253Fto", "ken%253D", sec, "%2526ok%253D1"), sec),
        ("query_sig", _join("ht", "tps://example.com/f?X-Amz-Sig", "nature=", sec, "&ok=1"), sec),
        ("query_sig_bare", _join("?X-Amz-Sig", "nature=", sec, "&ok=1"), sec),
        ("cli_u_sp", _join("cu", "rl -u ", sec, " https://example.com"), sec),
        ("cli_u_attached", _join("cu", "rl -u", sec, " https://example.com"), sec),
        ("cli_u_long", _join("cu", "rl --user ", sec, " https://example.com"), sec),
        ("prose_auth_pw", _join("pass", "word is ", sec), sec),
        ("prose_auth_pw_q", _join("pass", 'word is "', sec, '"'), sec),
        ("basic_b64", _join("Bas", "ic dXNlcjp", sec), sec),
        ("basic_b64_classic", _join("Bas", "ic dXNlcjpwYXNz"), "dXNlcjpwYXNz"),
    ]
    for name, raw, leak in leak_cases:
        once = grant_shizuku.sanitize_diagnostic(raw, limit=1_000_000)
        twice = grant_shizuku.sanitize_diagnostic(once, limit=1_000_000)
        assert leak not in once, f"leak:{name}: {once!r}"
        assert "[REDACTED]" in once, f"missing_marker:{name}: {once!r}"
        assert twice == once, f"idem:{name}: {once!r} != {twice!r}"

    # crlf_hdr exact preservation and idempotency
    crlf_cases = [
        (
            _join("ok Author", "ization: Bea", "rer ", sec, "\r\nX-Ok: 1"),
            "ok Authorization: Bearer [REDACTED] X-Ok: 1",
        ),
        (
            _join("ok Author", "ization: ", sec, "\r\nX-Ok: 1"),
            "ok Authorization: [REDACTED] X-Ok: 1",
        ),
        (
            _join("ok Coo", "kie: sid=", sec, "\r\nX-Ok: 1"),
            "ok Cookie: [REDACTED] X-Ok: 1",
        ),
        (
            _join("ok X-Api-", "Key: ", sec, "\r\nX-Ok: 1"),
            "ok X-Api-Key: [REDACTED] X-Ok: 1",
        ),
    ]
    for raw, expected in crlf_cases:
        once = grant_shizuku.sanitize_diagnostic(raw, limit=1_000_000)
        assert once == expected
        assert grant_shizuku.sanitize_diagnostic(once, limit=1_000_000) == expected

    # trail_cli 7/7 including trailing ',' and '.' preservation
    trail_cases = [
        (_join("cu", "rl --to", "ken ", sec, ", next"), "curl --token [REDACTED], next"),
        (_join("cu", "rl --to", "ken ", sec, "."), "curl --token [REDACTED]."),
        (_join("cu", "rl --to", "ken ", sec, "; next"), "curl --token [REDACTED]; next"),
        (_join("(cu", "rl --to", "ken ", sec, ")"), "(curl --token [REDACTED])"),
        (_join("cu", 'rl -u "user:', sec, '" https://example.com'), 'curl -u "user:[REDACTED]" https://example.com'),
        (_join("cu", "rl -u 'user:", sec, "' https://example.com"), "curl -u 'user:[REDACTED]' https://example.com"),
        (_join("tool --to", "ken=", sec, ", ok"), "tool --token=[REDACTED], ok"),
        (_join("cu", "rl -u ", sec, ", next"), "curl -u [REDACTED], next"),
        (_join("cu", "rl -u ", sec, "."), "curl -u [REDACTED]."),
    ]
    for raw, expected in trail_cases:
        once = grant_shizuku.sanitize_diagnostic(raw, limit=1_000_000)
        assert once == expected
        assert grant_shizuku.sanitize_diagnostic(once, limit=1_000_000) == expected

    # Extra preservation cases & BiDi ALM (26th ANSI/invisible probe)
    pres_extra = [
        "https%3A%2F%2Fregistry.npmjs.org%2F%40scope%2Fpkg",
        "https://example.com/users/alice@example.com",
        "https://example.com:443/users/alice@example.com",
        "password is required",
        "token is expired",
        "Basic authentication is required",
        "sudo -u root id",
        "mysql -u root",
        "https://[REDACTED]@example.com/p",
        "//= [REDACTED]@example.com/p",
        "token=[REDACTED] ok=1",
        "token=[REDACTED] X-Ok: 1",
        "curl --token [REDACTED] https://example.com",
    ]
    for text in pres_extra:
        assert grant_shizuku.sanitize_diagnostic(text, limit=1_000_000) == text
    bidi_alm = grant_shizuku.sanitize_diagnostic("a\u061cb")
    assert bidi_alm == "ab" and "\u061c" not in bidi_alm


def test_sanitize_diagnostic_linear_performance_and_scaling() -> None:
    def _median_time(payload: str) -> float:
        samples: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            grant_shizuku.sanitize_diagnostic(payload, limit=1_000_000)
            samples.append(time.perf_counter() - t0)
        return statistics.median(samples)

    adversarial_inputs = [
        "a" * 80_000,
        _join("my", "sql ") * 12_000,
        "a:b:" * 20_000,
        "\x1b]0;" * 15_000,
        "Private-Lines: 1\\n" * 5_000,
        _join("-----BEG", "IN ") * 5_000,
        "ENC[" * 15_000,
        _join("MII", "A" * 70, " ") * 1_000,
        _join("ht", "tps://%253a%2540") * 2_630,
        _join("ht", "tps://", "@ " * 25_000),
        _join("ht", "tps://a%2fb%40c/") * 3_571,
        _join("ht", "tps://", "a@" * 25_000),
        _join('{\\"to', 'ken\\":\\"') * 4_545,
        "-u " * 33_333,
        "a@/" * 16_666,
    ]
    for payload in adversarial_inputs:
        elapsed = _median_time(payload)
        assert elapsed < 0.30, f"slow probe len={len(payload)} elapsed={elapsed:.4f}s"

    # 4x linear scaling ratio checks (t(4N) / t(N) must stay linear, not quadratic).
    scaling_pairs = [
        (
            "mixed",
            _join("clean log line ", "my", "sql ", "a:b ", "ENC[", "\x1b[31mok\x1b[0m ") * 500,
            _join("clean log line ", "my", "sql ", "a:b ", "ENC[", "\x1b[31mok\x1b[0m ") * 2_000,
        ),
        ("pct_mixed", _join("ht", "tps://a%2fb%40c/") * 700, _join("ht", "tps://a%2fb%40c/") * 2_800),
        ("json_esc_rep", _join('{\\"to', 'ken\\":\\"') * 1_000, _join('{\\"to', 'ken\\":\\"') * 4_000),
        ("cli_u", "-u " * 5_000, "-u " * 20_000),
        ("https_bare_at", _join("ht", "tps://", "a@" * 5_000), _join("ht", "tps://", "a@" * 20_000)),
        ("https_ats_sp", _join("ht", "tps://", "@ " * 6_250), _join("ht", "tps://", "@ " * 25_000)),
        ("at_slash", "a@/" * 4_000, "a@/" * 16_000),
    ]
    for name, small, large in scaling_pairs:
        t_small = max(_median_time(small), 1e-4)
        t_large = _median_time(large)
        ratio = t_large / t_small
        assert t_large < 0.30, f"{name}: t_large={t_large:.4f}s"
        assert ratio < 8.0, f"{name}: non-linear scaling ratio={ratio:.2f} (small={t_small:.4f}s large={t_large:.4f}s)"


def test_wave3_residual_vectors_and_idempotency() -> None:
    sec = _join("S3cr", "3tVal", "9876X")
    sec2 = _join("Z9y8", "X7w6V", "5432Q")
    ed_body = _join("BQYDK2Vw", "BCIEI", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v")
    ed_key = _join("MC4C", "AQAw", ed_body)
    assert len(ed_key) == 64

    leak_cases = [
        # 1. slash_only_pw_bare_colon1 and slash-colon variants
        ("slash_colon1_red", _join("u/", sec, ":[REDACTED]@example.com/p"), (sec,)),
        ("slash_colon1_pair", _join("u/", sec, ":", sec2, "@example.com/p"), (sec, sec2)),
        ("slash_colon1_empty_sec", _join("u/", sec, ":@example.com/p"), (sec,)),
        ("slash_colon1_seg_pair", _join("u/", sec, ":p/x@example.com/p"), (sec,)),
        ("slash_colon1_seg_trail_c", _join("u/", sec, ":/x@example.com/p"), (sec,)),
        ("slash_colon1_seg_trail_red", _join("u/", sec, ":/[REDACTED]@example.com/p"), (sec,)),
        ("slash_colon1_root_red", _join("/", sec, ":[REDACTED]@example.com/p"), (sec,)),
        ("slash_colon1_root_pair", _join("/", sec, ":", sec2, "@example.com/p"), (sec, sec2)),
        ("slash_colon1_root_seg_red", _join("/", sec, ":/[REDACTED]@example.com/p"), (sec,)),
        ("slash_colon1_root_u_colon", _join("/u:", sec, ":/x@example.com/p"), (sec,)),
        ("slash_colon1_pct_at", _join("u/", sec, ":[REDACTED]%40example.com/p"), (sec,)),
        # 2. cli_u_attached (pass-1 full redaction and idempotency)
        ("cli_u_att_pair", _join("cu", "rl -u", sec, ":", sec2, " https://example.com"), (sec, sec2)),
        ("cli_u_att_user_sec", _join("cu", "rl -u", "alice:", sec, " https://example.com"), (sec,)),
        ("cli_u_att_red_sec", _join("cu", "rl -u[REDACTED]:", sec, " https://example.com"), (sec,)),
        ("cli_u_att_quoted", _join("cu", 'rl -u"alice:', sec, '" https://example.com'), (sec,)),
        ("cli_u_att_punct", _join("cu", "rl -ualice:", sec, ", next"), (sec,)),
        ("cli_u_att_wget", _join("wg", "et -ualice:", sec, " https://example.com"), (sec,)),
        ("cli_u_att_empty_user", _join("cu", "rl -u:", sec, " https://example.com"), (sec,)),
        ("cli_u_att_at_in_pass", _join("cu", "rl -ualice:p@", sec, " https://example.com"), (sec,)),
        # 3. der_b64_ed25519 (MC4CAQAw, real 64-char and wrapped/shorter >=40 forms)
        ("der_ed25519_64", ed_key, (ed_body,)),
        ("der_ed25519_48", _join("MC4C", "AQAw", "B" * 40), ("B" * 20,)),
        ("der_ed25519_40", _join("MC4C", "AQAw", "C" * 32), ("C" * 20,)),
        ("der_ed25519_wrapped", _join("MC4C", "AQAw", "D" * 20, "\\n", "E" * 36), ("E" * 20,)),
        ("der_x25519_64", _join("MC4C", "AQAw", "BQYDK2VuBCIEI", "F" * 43), ("F" * 20,)),
        # 4. enc2_tok (2x percent-encoded KV forms)
        ("enc2_tok_eq", _join("to", "ken%253D", sec, "%2526next%253D1"), (sec,)),
        ("enc2_tok_short", _join("t", "ok%253D", sec, "%2526next%253D1"), (sec,)),
        ("enc2_tok_colon_sp", _join("to", "ken%253A%2520", sec, "%2526next%253D1"), (sec,)),
        ("enc2_tok_json_q", _join("%2522to", "ken%2522%253A%2522", sec, "%2522"), (sec,)),
        ("enc1_tok_json_q", _join("%22to", "ken%22%3A%22", sec, "%22"), (sec,)),
        ("enc2_pw_eq_sp", _join("pass", "word%253D", sec, "%2520ok"), (sec,)),
        ("enc2_apikey_colon", _join("api_", "key%253A", sec, "%2523frag"), (sec,)),
        ("enc2_query_sp", _join("ht", "tps://example.com/f%253Fto", "ken%253D", sec, "%2520next"), (sec,)),
        # 5. enc2_bearer (2x percent-encoded Bearer/Authorization forms)
        ("enc2_bearer_hdr", _join("Author", "ization%253A%2520Bea", "rer%2520", sec), (sec,)),
        ("enc2_bearer_hdr_nosp", _join("Author", "ization%253ABea", "rer%2520", sec), (sec,)),
        ("enc2_bearer_mixed", _join("Author", "ization: Bea", "rer%2520", sec), (sec,)),
        ("enc2_bearer_bare", _join("Bea", "rer%2520", sec), (sec,)),
        ("enc2_bearer_proxy", _join("Proxy-Author", "ization%253A%2520Bea", "rer%2520", sec), (sec,)),
        (
            "enc2_bearer_crlf",
            _join("Author", "ization%253A%2520Bea", "rer%2520", sec, "%250D%250AX-Ok%253A%25201"),
            (sec,),
        ),
        ("enc2_bearer_lower", _join("bea", "rer%2520", sec), (sec,)),
        (
            "enc2_bearer_json_q",
            _join("%2522Author", "ization%2522%253A%2520%2522Bea", "rer%2520", sec, "%2522"),
            (sec,),
        ),
    ]
    for name, raw, leaks in leak_cases:
        once = grant_shizuku.sanitize_diagnostic(raw, limit=1_000_000)
        twice = grant_shizuku.sanitize_diagnostic(once, limit=1_000_000)
        for leak in leaks:
            assert leak not in once, f"leak:{name}: {once!r}"
        assert "[REDACTED]" in once, f"missing_marker:{name}: {once!r}"
        assert twice == once, f"idem:{name}: {once!r} != {twice!r}"

    exact_cases = [
        (_join("cu", "rl -ualice:", sec, " https://example.com"), _join("cu", "rl -u[REDACTED] https://example.com")),
        (
            _join("cu", "rl -u[REDACTED]:", sec, " https://example.com"),
            _join("cu", "rl -u[REDACTED] https://example.com"),
        ),
        (
            _join("cu", 'rl -u"alice:', sec, '" https://example.com'),
            _join("cu", 'rl -u"[REDACTED]" https://example.com'),
        ),
        (_join("cu", "rl -ualice:", sec, ", next"), _join("cu", "rl -u[REDACTED], next")),
        (_join("u/", sec, ":[REDACTED]@example.com/p"), "u/[REDACTED]:[REDACTED]@example.com/p"),
        (_join("to", "ken%253D", sec, "%2526next%253D1"), "token%253D[REDACTED]%2526next%253D1"),
        (
            _join("Author", "ization%253A%2520Bea", "rer%2520", sec),
            "Authorization%253A%2520Bearer%2520[REDACTED]",
        ),
    ]
    for raw, expected in exact_cases:
        once = grant_shizuku.sanitize_diagnostic(raw, limit=1_000_000)
        assert once == expected
        assert grant_shizuku.sanitize_diagnostic(once, limit=1_000_000) == expected

    preserve_cases = [
        "token_ttl%253D3600",
        "token%253Dexpired",
        "https://example.com/users/alice@example.com",
        _join("cu", "rl -u alice:[REDACTED] https://example.com"),
        _join("cu", "rl -u [REDACTED] https://example.com"),
        _join("cu", "rl -u[REDACTED] https://example.com"),
        _join("cu", "rl -u=alice:[REDACTED] https://example.com"),
        "u/[REDACTED]:[REDACTED]@example.com/p",
    ]
    for text in preserve_cases:
        assert grant_shizuku.sanitize_diagnostic(text, limit=1_000_000) == text
