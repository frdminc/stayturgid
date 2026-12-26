"""Unit tests for the fdroid_client lookup plugin (#59: timeout-wrap control-node adb calls).

See test_adb_device_lookup.py for why these live here rather than under the
collection's tests/unit/plugins/lookup/."""

from __future__ import annotations

import importlib.util
import math
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from ansible.errors import AnsibleError
from conftest import REPO

MODULE_PATH = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/lookup/fdroid_client.py"
SPEC = importlib.util.spec_from_file_location("fdroid_client_lookup", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
mod: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


class _FakePopen:
    def __init__(
        self,
        cmd: list[str],
        *,
        returncode: int | None = 0,
        stdout: str = "",
        stderr: str = "",
        communicate_exc: BaseException | None = None,
        on_communicate: Any = None,
        pid: int = 42424,
    ) -> None:
        self.cmd = cmd
        self.returncode = returncode
        self._stdout_val = stdout
        self._stderr_val = stderr
        self._communicate_exc = communicate_exc
        self._on_communicate = on_communicate
        self.pid = pid
        self.communicate_calls: list[float | None] = []
        self.terminated = False
        self.killed = False
        self.waited = False
        self.stdout = SimpleNamespace(closed=False, close=self._close_stdout)
        self.stderr = SimpleNamespace(closed=False, close=self._close_stderr)

    def _close_stdout(self) -> None:
        self.stdout.closed = True

    def _close_stderr(self) -> None:
        self.stderr.closed = True

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        self.communicate_calls.append(timeout)
        if self._on_communicate is not None:
            self._on_communicate(timeout)
        if self._communicate_exc is not None:
            exc = self._communicate_exc
            self._communicate_exc = None
            raise exc
        return self._stdout_val, self._stderr_val

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout: float | None = None) -> int:
        self.waited = True
        return -9 if self.returncode is None else self.returncode


def test_target_from_cmd_extracts_serial() -> None:
    assert mod._target_from_cmd(["adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"]) == "SERIAL123"
    assert mod._target_from_cmd(["adb", "connect", "192.0.2.9:5555"]) == "192.0.2.9:5555"
    assert (
        mod._target_from_cmd(["/usr/bin/timeout", "30", "adb", "-s", "SERIAL123", "shell", "pm list packages"])
        == "SERIAL123"
    )
    assert mod._target_from_cmd(["/usr/bin/evil-timeout", "30", "adb", "-s", "SERIAL123"]) == "SERIAL123"
    assert mod._target_from_cmd(None) == "control-node adb"
    assert mod._target_from_cmd("adb -s SERIAL123") == "control-node adb"
    spoofed = mod._target_from_cmd(["adb", "-s", "SERIAL123\x1b[31m\nspoof", "shell", "id"])
    assert "\x1b" not in spoofed
    assert "\n" not in spoofed
    assert "SERIAL123" in spoofed


def test_raw_run_command_announces_using_before_run_and_free_after(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Assert strict ordering and hardened Popen options."""
    captured_kwargs: dict[str, Any] = {}

    def fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        captured_kwargs.update(kwargs)

        def check_mid(_timeout: float | None) -> None:
            mid_call_err = capsys.readouterr().err
            assert "USING — SERIAL123" in mid_call_err, mid_call_err
            assert "FREE — SERIAL123" not in mid_call_err, mid_call_err

        return _FakePopen(cmd, on_communicate=check_mid)

    monkeypatch.setattr(mod.subprocess, "Popen", fake_popen)

    rc, out, err = mod._raw_run_command(["adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"])

    assert (rc, out, err) == (0, "", "")
    assert captured_kwargs["shell"] is False
    assert captured_kwargs["start_new_session"] is True
    assert captured_kwargs["errors"] == "replace"
    assert captured_kwargs["encoding"] == "utf-8"
    assert captured_kwargs["stdin"] is subprocess.DEVNULL
    assert captured_kwargs["close_fds"] is True
    assert captured_kwargs["text"] is True
    after_call_err = capsys.readouterr().err
    assert "USING — SERIAL123" not in after_call_err, after_call_err
    assert "FREE — SERIAL123" in after_call_err, after_call_err


def test_run_command_wraps_with_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(cmd)
        return 0, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    rc, _out, _err = mod._run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"])

    assert rc == 0
    assert len(seen) == 1
    wrapped = seen[0]
    assert wrapped[0].endswith("timeout"), wrapped
    assert wrapped[1] == "30", wrapped
    assert wrapped[2:] == ["adb", "-s", "dev", "shell", "pm list packages --user 0"], wrapped


def test_lookup_module_uses_wrapped_run_command(monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end: LookupModule.run() funnels through the timeout-wrapping _run_command."""
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(cmd)
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            return 0, "package:com.looker.droidify\n", ""
        return 0, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))
    result = lm.run(["dev"])
    result_list = lm.run(["dev"], wantlist=True)

    assert result == ["com.looker.droidify/.MainActivity"]
    assert result_list == ["com.looker.droidify/.MainActivity"]
    assert seen, "expected at least one wrapped adb call"
    assert all(cmd[0].endswith("timeout") and cmd[1] == "30" for cmd in seen), seen


@pytest.mark.parametrize(
    "valid_device",
    [
        "dev",
        "SERIAL123",
        "EXAMPLE-SERIAL",
        "emulator-5554",
        "adb-R5CW123456A-aBcDeF._adb-tls-connect._tcp",
        "192.0.2.9:5555",
        "phone.example.com:5555",
        "[::1]:5555",
        "[2001:db8::1]:5555",
    ],
)
def test_validate_device_accepts_valid_specs(valid_device: str) -> None:
    assert mod._validate_device(valid_device) == valid_device


@pytest.mark.parametrize(
    "bad_device",
    [
        None,
        123,
        True,
        ["dev"],
        "",
        " ",
        "a" * 260,
        "-s",
        "--help",
        "-L",
        "dev;id",
        "dev|cat",
        "dev&id",
        "$(id)",
        "`id`",
        "dev\nfoo",
        "dev\x00foo",
        "dev\u202efoo",
        "dev\x9b31m",
        "dev name",
        "dev/sub",
        "dev..one",
        "dev-",
        "192.0.2.9:0",
        "192.0.2.9:65536",
        "192.0.2.9:05555",
        "192.0.2.9:abc",
        "192.0.2.9:",
        ":5555",
        "999.1.1.1:5555",
        "host:5555:6666",
        "[::1]",
        "[not-an-ip]:5555",
        "[::1]:0",
        "host.:5555",
    ],
)
def test_validate_device_rejects_invalid_specs(bad_device: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._validate_device(bad_device)


def test_lookup_module_validation_guards() -> None:
    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))
    for bad_terms in ([], ["dev", "extra"], "dev", None, [123], [""], ["a" * 1025], ["dev\x00"], ["dev\u202e"]):
        with pytest.raises(AnsibleError):
            lm.run(bad_terms)
    lm_any: Any = lm
    with pytest.raises(AnsibleError):
        lm_any.run(["dev"], variables=["not-a-mapping"])
    with pytest.raises(AnsibleError):
        lm.run(["dev"], wantlist="yes")
    lm_no_templar = mod.LookupModule(loader=None, templar=None)
    with pytest.raises(AnsibleError):
        lm_no_templar.run(["dev"])
    secret = _join("gh", "p_", "Xy9z", "Ab12", "Cd34", "Ef56", "Gh78", "Ij90")

    def boom(_term: str) -> str:
        raise ValueError(_join("bad ", "tok", "en=", secret))

    lm_err = mod.LookupModule(loader=None, templar=SimpleNamespace(template=boom))
    with pytest.raises(AnsibleError) as exc_info:
        lm_err.run(["{{ x }}"])
    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_cmd",
    [
        None,
        "adb devices",
        [],
        ["adb"] * 33,
        ["adb", "a" * 4097],
        ["adb", 123],
        ["adb", "-s", "dev\x00"],
        ["adb", "-s", "dev\n"],
        ["/bin/sh", "-c", "id"],
        ["-adb", "devices"],
        ["/usr/bin/timeout", "30"],
        ["/usr/bin/timeout", "0", "adb", "devices"],
        ["/usr/bin/timeout", "030", "adb", "devices"],
        ["/usr/bin/timeout", "999", "adb", "devices"],
        ["/usr/bin/timeout", "30", "/bin/sh", "-c", "id"],
        ["adb", "-s"],
        ["adb", "-s", "-L", "shell", "id"],
        ["adb", "connect"],
        ["adb", "connect", "bad;host:5555"],
    ],
)
def test_validate_cmd_rejects_unsafe_vectors(bad_cmd: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._validate_cmd(bad_cmd)


@pytest.mark.parametrize("bad_timeout", [True, False, 0, -1, 301, math.nan, math.inf, "30"])
def test_normalize_timeout_rejects_invalid_values(bad_timeout: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._normalize_timeout(bad_timeout, ["adb", "devices"])


def test_raw_run_command_timeout_reaps_process_group(monkeypatch: pytest.MonkeyPatch) -> None:
    signals_sent: list[tuple[int, int]] = []

    class _AlwaysTimeoutPopen(_FakePopen):
        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            self.communicate_calls.append(timeout)
            raise subprocess.TimeoutExpired(["adb"], timeout or 1)

    fake_proc = _AlwaysTimeoutPopen(
        ["adb", "-s", "dev", "shell", "pm list packages --user 0"],
        returncode=None,
        pid=51515,
    )

    def fake_killpg(pgid: int, sig: int) -> None:
        signals_sent.append((pgid, sig))

    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: fake_proc)
    monkeypatch.setattr(mod.os, "killpg", fake_killpg)

    with pytest.raises(AnsibleError) as exc_info:
        mod._raw_run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"], timeout=1)

    assert "timed out" in str(exc_info.value)
    assert signals_sent == [(51515, signal.SIGTERM), (51515, signal.SIGKILL)]
    assert fake_proc.waited is True
    assert fake_proc.stdout.closed is True
    assert fake_proc.stderr.closed is True


def test_raw_run_command_killpg_eperm_falls_back_to_terminate_kill(monkeypatch: pytest.MonkeyPatch) -> None:
    class _AlwaysTimeoutPopen(_FakePopen):
        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            self.communicate_calls.append(timeout)
            raise subprocess.TimeoutExpired(["adb"], timeout or 1)

    fake_proc = _AlwaysTimeoutPopen(["adb", "devices"], returncode=None, pid=61616)

    def deny_killpg(_pgid: int, _sig: int) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: fake_proc)
    monkeypatch.setattr(mod.os, "killpg", deny_killpg)

    with pytest.raises(AnsibleError):
        mod._raw_run_command(["adb", "devices"], timeout=1)

    assert fake_proc.terminated is True
    assert fake_proc.killed is True
    assert fake_proc.stdout.closed is True
    assert fake_proc.stderr.closed is True


def test_raw_run_command_real_process_group_timeout_reap() -> None:
    script = "import time; time.sleep(30)"
    with subprocess.Popen(
        [sys.executable, "-c", script],
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            mod._reap_process_group(proc)
            assert proc.poll() is not None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda s: OSError(_join("os fail ", "tok", "en=", s)),
        lambda s: subprocess.SubprocessError(_join("sub fail ", "Bea", "rer ", s)),
        lambda s: ValueError(_join("val fail ", "pass", "word=", s)),
        lambda s: TypeError(_join("type fail ", "ap", "i_key=", s)),
    ],
)
def test_raw_run_command_guards_exceptions_and_sanitizes(monkeypatch: pytest.MonkeyPatch, exc_factory: Any) -> None:
    secret = _join("Z9x", "Qw8", "Er7", "Ty6", "Ui5", "Op4")

    def raise_popen(_cmd: list[str], **_kwargs: Any) -> Any:
        raise exc_factory(secret)

    monkeypatch.setattr(mod.subprocess, "Popen", raise_popen)
    with pytest.raises(AnsibleError) as exc_info:
        mod._raw_run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"])
    msg = str(exc_info.value)
    assert secret not in msg
    assert "[REDACTED]" in msg


def test_raw_run_command_sanitizes_stdout_stderr_and_rejects_bad_rc(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _join("S3cr", "3tVa", "lue9", "8765")
    fake_proc = _FakePopen(
        ["adb", "-s", "dev", "shell", "pm list packages --user 0"],
        returncode=0,
        stdout=_join("package:com.looker.droidify\n", "tok", "en=", secret, "\n"),
        stderr=_join("\x1b[31m", "Bea", "rer ", secret, "\x1b[0m"),
    )
    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: fake_proc)
    rc, out, err = mod._raw_run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"])
    assert rc == 0
    assert "package:com.looker.droidify" in out
    assert secret not in out
    assert secret not in err
    assert "\x1b" not in err
    assert "[REDACTED]" in err

    bad_rc_proc = _FakePopen(["adb", "devices"], returncode=True)
    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: bad_rc_proc)
    with pytest.raises(AnsibleError):
        mod._raw_run_command(["adb", "devices"])


def test_sanitizer_core_and_extra_adversarial_probes() -> None:
    tok = _join("Zk9", "Lm8", "Pq7", "Rs6", "Tv5", "Wx4")
    tok_b64 = _join(
        "MII",
        "EvQ",
        "IBA",
        "DAN",
        "Bgk",
        "qhk",
        "iG9",
        "w0B",
        "AQE",
        "FAA",
        "SCB",
        "Kc0",
        "123",
        "456",
        "789",
        "0ab",
        "cde",
        "fGH",
        "IJK",
        "LMN",
        "OPQ",
        "RST",
        "UVW",
        "XYZ",
        "012",
        "345",
        "678",
        "9+/",
    )
    ed_der = _join(
        "MC4",
        "CAQ",
        "AwB",
        "QYD",
        "K2V",
        "wBC",
        "IEI",
        "AbC",
        "dEf",
        "GhI",
        "jKl",
        "MnO",
        "pQr",
        "StU",
        "vWx",
        "Yz0",
        "123",
        "456",
        "789",
        "012",
        "345",
        "678",
    )
    pem_rsa = _join(
        "-----BE", "GIN ", "RSA ", "PRIVATE ", "KEY-----\n", tok, "\n-----E", "ND ", "RSA ", "PRIVATE ", "KEY-----"
    )
    pem_ssh = _join(
        "-----BE",
        "GIN ",
        "OPENSSH ",
        "PRIVATE ",
        "KEY-----\n",
        tok,
        "\n-----E",
        "ND ",
        "OPENSSH ",
        "PRIVATE ",
        "KEY-----",
    )
    pem_json = _join(
        '{"k":"',
        "-----BE",
        "GIN ",
        "EC ",
        "PRIVATE ",
        "KEY-----",
        r"\n",
        tok,
        r"\n",
        "-----E",
        "ND ",
        "EC ",
        "PRIVATE ",
        "KEY-----",
        '"}',
    )
    pem_trunc = _join("-----BE", "GIN ", "PRIVATE ", "KEY-----\n", tok)
    ppk_v3 = _join(
        "PuTTY-User-",
        "Key-File-3: ssh-rsa\nEncryption: none\nPrivate-Lines: 2\n",
        tok,
        "\nPrivate-MAC: deadbeef01234567",
    )
    ppk_json = _join(
        '{"k":"',
        "PuTTY-User-",
        "Key-File-2: ssh-rsa",
        r"\n",
        "Encryption: none",
        r"\n",
        "Private-Lines: 2",
        r"\n",
        tok,
        r"\n",
        "Private-MAC: 01234567abcdef",
        '"}',
    )
    ppk_trunc = _join("PuTTY-User-", "Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n", tok)
    ppk_priv_only = _join("Private-Lines: 2\n", tok, "ABCD1234")
    disc_v10 = _join("https://", "discord", ".com/api/v10/webhooks/", "123456789012345678/", tok)
    disc_v9 = _join("https://", "discord", ".com/api/v9/webhooks/", "123456789012345678/", tok)
    disc_unver = _join("https://", "discordapp", ".com/api/webhooks/", "123456789012345678/", tok)
    slack_12 = _join("https://", "hooks.", "slack", ".com/services/", "T01234567/", "B01234567/", "AbCdEf123456")

    core_probes: list[tuple[str, str]] = [
        ("pem_rsa", pem_rsa),
        ("pem_ssh", pem_ssh),
        ("pem_json", pem_json),
        ("pem_trunc", pem_trunc),
        ("ppk_v3", ppk_v3),
        ("ppk_json", ppk_json),
        ("ppk_trunc", ppk_trunc),
        ("ppk_priv_only", ppk_priv_only),
        ("der_b64_pkcs8_80", tok_b64),
        ("der_ed25519", ed_der),
        ("uri_raw", _join("https://", "alice:", tok, "@host.example/p")),
        ("uri_1x", _join("https%3A%2F%2F", "alice%3A", tok, "%40host.example%2Fp")),
        ("uri_2x", _join("https%253A%252F%252F", "alice%253A", tok, "%2540host.example%252Fp")),
        ("uri_bare_at_slash", _join("https://", tok, "@/path")),
        ("uri_slash_pw", _join("https://", "alice:/", tok, "@host.example")),
        ("uri_multi_at", _join("http://", "alice:", tok, "@ss@host.example")),
        ("bare_userinfo", _join("alice:", tok, "@host.example")),
        ("bare_userinfo_1x", _join("alice%3A", tok, "%40host.example")),
        ("bare_userinfo_2x", _join("alice%253A", tok, "%2540host.example")),
        ("bare_userinfo_slash_pw", _join("alice:/", tok, "@host.example")),
        ("spaced_redacted_at", _join("https://", "[REDACTED] ", tok, "@host.example")),
        ("bare_spaced_redacted_at", _join("[REDACTED] ", tok, "@host.example")),
        ("query_raw", _join("https://example.com/?", "tok", "en=", tok, "&ok=1")),
        ("query_1x", _join("https://example.com/?", "tok", "en%3D", tok, "%26ok%3D1")),
        ("query_2x", _join("https://example.com/?", "tok", "en%253D", tok, "%2526ok%253D1")),
        ("query_key", _join("https://example.com/?", "k", "ey=", tok)),
        ("env_tok", _join("GITHUB_", "TOKEN=", tok)),
        ("env_aws", _join("AWS_SECRET_ACCESS_", "KEY=", tok)),
        ("yaml_pw", _join("pass", "word: ", tok)),
        ("json_tok", _join('{"access_', 'token": "', tok, '"}')),
        ("json_pw", _join('{"pass', 'word": "', tok, '"}')),
        ("json_camel", _join('{"api', 'Key": "', tok, '"}')),
        ("json_esc_kv", _join(r"{\"to", r"ken\":\"", tok, r"\"}")),
        ("json_esc2_kv", _join(r'\\"to', r'ken\\":\\"', tok, r'\\"')),
        (
            "digest_hdr",
            _join(
                "Authori",
                "zation: ",
                "Digest ",
                'username="alice", realm="r@ex", nonce="',
                tok,
                '", response="',
                tok,
                '"',
            ),
        ),
        ("digest_standalone", _join("Digest ", 'username="alice", nonce="', tok, '", response="', tok, '"')),
        ("dbl_bracket_digest", _join("Digest ", "[[REDACTED]] ", tok)),
        ("bearer_hdr", _join("Authori", "zation: ", "Bea", "rer ", tok)),
        ("token_hdr", _join("Authori", "zation: ", "Tok", "en ", tok)),
        ("basic_hdr", _join("Authori", "zation: ", "Bas", "ic ", tok)),
        ("nocolon_x_api", _join("X-API-", "Key ", tok)),
        ("nocolon_x_auth", _join("X-Auth-", "Token ", tok)),
        ("nocolon_priv_tok", _join("Private-", "Token ", tok)),
        ("nocolon_x_goog", _join("X-Goog-", "Api-Key ", tok)),
        ("nocolon_x_slack", _join("X-Slack-", "Signature ", tok)),
        ("uri_triple_slash_pw", _join("https://", "alice:///", tok, "@host.example")),
        ("cli_u", _join("curl ", "-u ", "alice:", tok, " https://example.com")),
        ("cli_u_attached", _join("curl ", "-u", "alice:", tok, " https://example.com")),
        ("cli_user_eq", _join("curl ", "--user=", "alice:", tok, " https://example.com")),
        ("cli_bearer_dbl_oauth", _join("curl ", "--oauth2-", "bearer ", "[[REDACTED]] ", tok, " https://example.com")),
        ("cli_bearer_dbl", _join("curl ", "--bea", "rer ", "[[REDACTED]] ", tok, " https://example.com")),
        ("cli_bearer_single", _join("curl ", "--bea", "rer ", "[REDACTED] ", tok, " https://example.com")),
        ("smuggle_tok_space", _join("tok", "en= ", "[REDACTED] ", tok)),
        ("smuggle_tok_slash", _join("tok", "en=//", "[REDACTED] ", tok)),
        ("smuggle_tok_multi", _join("tok", "en=// ", "[REDACTED] [REDACTED] ", tok)),
        ("smuggle_bare_slash", _join("// ", "[REDACTED] ", tok)),
        ("smuggle_bearer_dbl", _join("Bea", "rer ", "[[REDACTED]] ", tok)),
        ("smuggle_bearer_single", _join("Bea", "rer ", "[REDACTED] ", tok)),
        ("ansi_split_bearer", _join("Bea", "\x1b[31m", "rer ", tok)),
        ("bidi_split_tok", _join("tok", "\u202e", "en=", tok)),
        ("discord_v10", disc_v10),
        ("discord_v9", disc_v9),
        ("discord_unver", disc_unver),
        ("slack_12", slack_12),
    ]

    leaks = 0
    idem_failures = 0
    for name, payload in core_probes:
        once = mod._sanitize_diagnostic(payload)
        twice = mod._sanitize_diagnostic(once)
        if tok in once or "deadbeef01234567" in once or "AbCdEf123456" in once:
            leaks += 1
            pytest.fail(f"secret leaked in probe {name}: {once!r}")
        if twice != once:
            idem_failures += 1
            pytest.fail(f"idempotency failed in probe {name}: {once!r} -> {twice!r}")
        assert "[REDACTED]" in once, (name, once)
    assert leaks == 0
    assert idem_failures == 0
    assert "http://[REDACTED]@host.example" == mod._sanitize_diagnostic(
        _join("http://", "alice:", tok, "@ss@host.example")
    )
    assert "https://[REDACTED]@host.example" == mod._sanitize_diagnostic(
        _join("https://", "alice:///", "@host.example")
    )
    assert mod._sanitize_diagnostic(_join("MII", "short", "12345")) == _join("MII", "short", "12345")


def test_sanitizer_24_ansi_control_bidi_probes() -> None:
    ansi_probes = [
        "\x1b[31mred\x1b[0m",
        "\x1b[1;38;5;196m256\x1b[0m",
        "\x1b[38;2;255;10;20mrgb\x1b[0m",
        "\x1b[10;20Hpos",
        "\x1b[2Jclr",
        "\x1b[?25lhide",
        "\x1b[0;1;2unterm",
        "\x9b31mc1sgr\x9b0m",
        "\x1b]0;title\x07ok",
        "\x1b]0;title\x1b\\ok",
        "\x1b]8;;https://evil.example\x07link\x1b]8;;\x07",
        "\x9d0;c1osc\x07ok",
        "\x9d0;c1osc\x9cok",
        "\x1bP1$q\x1b\\dcs",
        "\x901$q\x9cc1dcs",
        "\x1bXsos\x1b\\ok",
        "\x1b^pm\x1b\\ok",
        "\x1b_apc\x1b\\ok",
        "\x1b(Biso1",
        "\x1b)0iso2",
        "\x1bc\x1bMesc2",
        "\x85\x8ec1byte",
        "\u202ebidi_rlo\u2066iso\u2069",
        "a\x00b\x07c\x08d\x7fe\ufeff",
    ]
    assert len(ansi_probes) == 24
    for probe in ansi_probes:
        cleaned = mod._sanitize_diagnostic(probe)
        twice = mod._sanitize_diagnostic(cleaned)
        assert "\x1b" not in cleaned
        assert "\u202e" not in cleaned
        assert "\x00" not in cleaned
        assert "\x9b" not in cleaned
        assert "\x9d" not in cleaned
        assert "\x90" not in cleaned
        assert "\x9c" not in cleaned
        assert "\x85" not in cleaned
        assert "\x8e" not in cleaned
        assert "\ufeff" not in cleaned
        assert twice == cleaned


def test_sanitizer_9_preservation_probes() -> None:
    pres_probes = [
        _join("The ", "Bea", "rer ", "token expired; retry login."),
        _join("Bea", "rer ", "authentication is required for this endpoint."),
        _join("Error: invalid ", "tok", "en format in response"),
        _join("tok", "en: missing"),
        "https://github.com/org/repo/blob/main/file.py?page=2&sort=asc",
        "adb -s SERIAL123 shell pm list packages --user 0",
        "Contact alice@example.com for access.",
        "sha256 digest mismatch while verifying archive",
        "bypass=1 author=alice tiktok=0 sort_key=name public_key=abc status=401",
    ]
    assert len(pres_probes) == 9
    for probe in pres_probes:
        assert mod._sanitize_diagnostic(probe) == probe


def test_sanitizer_truncation_and_bracket_collapse_and_linear_time() -> None:
    raw = _join("abc ", "Bea", "rer ", "S3cr3t!", " xyz")
    truncated = mod._sanitize_diagnostic(raw, max_len=20)
    assert len(truncated) <= 20
    assert "[RED" not in truncated or "[REDACTED]" in truncated
    assert mod._sanitize_diagnostic(truncated, max_len=20) == truncated

    # Cut right inside "[REDACTED]" must back up before the bracket.
    sample = "prefix [REDACTED] suffix"
    cut_mid = mod._truncate_preserving_redacted(sample, 13)
    assert "[REDACTED]" not in cut_mid
    assert "[RED" not in cut_mid
    assert cut_mid == "prefix ..."

    assert mod._collapse_redacted_brackets("[[[REDACTED]]]") == "[REDACTED]"

    pathological_inputs = [
        "[" * 100_000 + "x",
        "[" * 50_000 + "REDACTED" + "]" * 50_000,
        "a@" * 50_000,
        "\x1b[0" * 50_000,
        "a_" * 30_000 + "x=1",
        _join("-----BE", "GIN ", "PRIVATE ", "KEY-----") * 5_000,
        "Digest " + "[" * 50_000,
        "https://" + "@ " * 25_000 + "example.com",
    ]
    t0 = time.perf_counter()
    for payload in pathological_inputs:
        _ = mod._sanitize_diagnostic(payload, max_len=256)
    elapsed = time.perf_counter() - t0
    assert elapsed <= 0.50, f"sanitizer too slow: {elapsed:.4f}s"


def test_sanitizer_wave2_regressions() -> None:
    tok = _join("Zk9", "Lm8", "Pq7", "Rs6", "Tv5", "Wx4")
    gh_pat = _join("gh", "p_", "A1b2C3d4", "E5f6G7h8", "I9j0K1l2", "M3n4O5p6", "Q7r8")
    gh_fine = _join("github_", "pat_", "11ABCDEFG_", "0123456789", "abcdefghij", "KLMNOPQRST")
    aws_akia = _join("AK", "IA", "01234567", "89ABCDEF")
    aws_asia = _join("AS", "IA", "01234567", "89ABCDEF")
    red = _join("[RED", "ACTED]")
    dbl_red = _join("[[RED", "ACTED]]")
    ovh_hdr = _join("X-", "Ovh-")

    probes: list[tuple[str, str, str]] = [
        ("gh_pat", gh_pat, gh_pat),
        ("gh_fine", gh_fine, gh_fine),
        ("aws_akia", aws_akia, aws_akia),
        ("aws_asia", aws_asia, aws_asia),
        ("key_gh_pat", _join("k", "ey=", gh_pat), gh_pat),
        ("key_aws_akia", _join("k", "ey=", aws_akia), aws_akia),
        ("cli_u_quoted_dq", _join("curl -u ", '"alice:', tok, '" https://example.com'), tok),
        ("cli_u_quoted_sq", _join("curl -u ", "'alice:", tok, "' https://example.com"), tok),
        ("cli_user_quoted", _join("curl --user=", '"alice:', tok, '" https://example.com'), tok),
        ("cli_u_val_quoted", _join("curl -u alice:", '"', tok, '" https://example.com'), tok),
        ("cli_u_unclosed", _join('curl -u "alice:', tok), tok),
        ("cli_u_esc_q", _join("curl -u ", '\\"alice:', tok, '\\" https://example.com'), tok),
        ("dbl_bracket_digest_comma", _join("Digest ", dbl_red, ", ", tok), tok),
        ("dbl_bracket_digest_comma_nosp", _join("Digest ", dbl_red, ",", tok), tok),
        ("dbl_bracket_digest_semi", _join("Digest ", dbl_red, "; ", tok), tok),
        ("dbl_bracket_digest_slash", _join("Digest ", dbl_red, "/", tok), tok),
        ("dbl_bracket_digest_eq", _join("Digest ", dbl_red, "=", tok), tok),
        ("dbl_bracket_digest_colon", _join("Digest: ", dbl_red, " ", tok), tok),
        ("dbl_bracket_digest_quoted", _join("Digest ", dbl_red, ' "', tok, '"'), tok),
        ("dbl_bracket_digest_resp", _join("Digest response=", dbl_red, " ", tok), tok),
        ("dbl_bracket_digest_lower", _join("digest username=a, ", dbl_red, " ", tok), tok),
        ("red_smug_at_slash_tok", _join("tok", "en=", red, " @/ ", tok), tok),
        ("red_smug_at_slash_pre", _join("tok", "en=@/ ", red, " ", tok), tok),
        ("red_smug_at_slash_bare", _join("@/ ", red, " ", tok), tok),
        ("red_smug_at_slash_post", _join(red, " @/ ", tok), tok),
        ("red_smug_at_slash_att", _join(red, "@/", tok), tok),
        ("red_smug_slash_tok", _join("tok", "en=", red, " / ", tok), tok),
        ("red_smug_slash_pre", _join("/ ", red, " ", tok), tok),
        ("red_smug_slash_post", _join(red, " / ", tok), tok),
        ("red_smug_pct_slash_tok", _join("tok", "en=", red, " %2f ", tok), tok),
        ("red_smug_pct_slash_pre", _join("%2f ", red, " ", tok), tok),
        ("red_smug_pct_slash_post", _join(red, " %2f ", tok), tok),
        ("red_smug_pct_slash_att", _join(red, "%2f", tok), tok),
        ("red_smug_colon_slash_tok", _join("tok", "en=", red, " :/ ", tok), tok),
        ("red_smug_colon_slash_pre", _join(":/ ", red, " ", tok), tok),
        ("red_smug_colon_slash_post", _join(red, " :/ ", tok), tok),
        ("slash_only_pw_bare_root", _join("/", tok, "@host.example"), tok),
        ("slash_only_pw_bare_triple", _join("///", tok, "@host.example"), tok),
        ("slash_only_pw_bare_uri", _join("https:///", tok, "@host.example"), tok),
        ("slash_only_pw_bare_sp1", _join("alice: /", tok, "@host.example"), tok),
        ("slash_only_pw_bare_sp2", _join("alice:/ ", tok, "@host.example"), tok),
        ("at_slash_bare_uri_empty", _join("https://@/", tok), tok),
        ("at_slash_bare_uri_user", _join("https://user@/", tok), tok),
        ("at_slash_bare_uri_red", _join("https://", red, "@/", tok), tok),
        ("at_slash_bare_uri_sp", _join("https://", tok, "@ /path"), tok),
        ("at_slash_bare_pct_uri_1", _join("https://", "%40%2f", tok), tok),
        ("at_slash_bare_pct_uri_2", _join("https://", "@%2f", tok), tok),
        ("at_slash_bare_pct_uri_3", _join("https%3a%2f%2f", "%40%2f", tok), tok),
        ("at_slash_bare_pct_uri_4", _join("https%253a%252f%252f", "%2540%252f", tok), tok),
        ("at_slash_bare_raw_1", _join("@/", tok), tok),
        ("at_slash_bare_raw_2", _join("%40%2f", tok), tok),
        ("at_slash_bare_raw_3", _join("%2540%252f", tok), tok),
        ("at_slash_bare_raw_4", _join(tok, "@ /path"), tok),
        ("colon_dbl_open_1", _join("tok", "en: [[", tok), tok),
        ("colon_dbl_open_2", _join("tok", "en:[[", tok), tok),
        ("colon_dbl_open_3", _join("tok", "en: [[ ", tok), tok),
        ("colon_dbl_open_4", _join("tok", "en: [[RED", "ACTED ", tok), tok),
        ("colon_dbl_open_5", _join("pass", "word: [[", tok), tok),
        ("colon_dbl_open_empty_arr", _join("tok", "en: [[] ", tok), tok),
        ("red_at_bare_tok_1", _join("tok", "en=", red, " @ ", tok), tok),
        ("red_at_bare_tok_2", _join(red, " @ ", tok), tok),
        ("red_at_bare_tok_3", _join("https://", red, " @ ", tok), tok),
        ("red_at_bare_tok_4", _join(red, "@", tok), tok),
        ("red_at_bare_tok_5", _join("@", red, " ", tok), tok),
        ("https_sp_at_1", _join("https:// ", tok, "@example.com"), tok),
        ("https_sp_at_2", _join("https:// ", tok, "@"), tok),
        ("https_sp_at_3", _join("https://alice: ", tok, "@example.com"), tok),
        ("ovh_app_key_hdr", _join(ovh_hdr, "Application: ", tok), tok),
        ("ovh_app_key_nc", _join(ovh_hdr, "Application ", tok), tok),
        ("ovh_app_key_env", _join("OVH_", "APPLICATION=", tok), tok),
        ("ovh_app_key_env2", _join("OVH_APP_", "KEY=", tok), tok),
        ("ovh_app_sec_hdr", _join(ovh_hdr, "Consumer: ", tok), tok),
        ("ovh_app_sec_nc", _join(ovh_hdr, "Consumer ", tok), tok),
        ("ovh_app_sec_env", _join("OVH_CONSUMER_", "KEY=", tok), tok),
        ("ovh_app_sec_env2", _join("OVH_APP_", "SEC=", tok), tok),
        ("ovh_sig_nc", _join(ovh_hdr, "Signature ", tok), tok),
    ]
    for name, payload, secret in probes:
        once = mod._sanitize_diagnostic(payload)
        twice = mod._sanitize_diagnostic(once)
        assert secret not in once, f"leaked {name}: {once!r}"
        assert twice == once, f"idempotency failed {name}: {once!r} -> {twice!r}"

    # Lone surrogates must be stripped by sanitizer and rejected by validators.
    cleaned_surr = mod._sanitize_diagnostic("a\ud800b\udfffc")
    assert cleaned_surr == "abc"
    assert mod._sanitize_diagnostic(cleaned_surr) == cleaned_surr
    with pytest.raises(AnsibleError):
        mod._validate_device("dev\ud800x")
    with pytest.raises(AnsibleError):
        mod._validate_raw_term("dev\udfffx")

    # Benign context around @, /, [REDACTED], quotes, and OVH timestamps stays intact.
    preserved = [
        _join("https://", red, "@host.example/p"),
        _join("https://", red, "@/path"),
        _join("/tmp/", red, "/report.txt"),
        _join("https://", red, "/file.py"),
        _join("curl -u ", red, ' "https://example.com/p"'),
        'curl -u "alice" https://example.com',
        _join("prefix ", red, " suffix"),
        _join(red, "@example.com"),
        "Contact: alice@example.com",
        "sha256 digest: abc123",
        _join("tok", "en: []"),
        _join("tok", "en: [missing]"),
        _join(ovh_hdr, "Timestamp: 1700000000"),
        "timeout_sec=30",
        "installed @scope/pkg@1.2.3 ok",
        "updated org/repo@v1.0.0 ok",
    ]
    for sample in preserved:
        assert mod._sanitize_diagnostic(sample) == sample

    # Scaling regression check for https_ats_sp (was O(N^2) ~0.63s at 50k chars).
    p_8k = "https://" + "@ " * 4_000 + "example.com"
    p_50k = "https://" + "@ " * 25_000 + "example.com"
    t0 = time.perf_counter()
    o_8k = mod._sanitize_diagnostic(p_8k, max_len=200_000)
    t_8k = time.perf_counter() - t0
    t0 = time.perf_counter()
    o_50k = mod._sanitize_diagnostic(p_50k, max_len=200_000)
    t_50k = time.perf_counter() - t0
    assert mod._sanitize_diagnostic(o_8k, max_len=200_000) == o_8k
    assert mod._sanitize_diagnostic(o_50k, max_len=200_000) == o_50k
    assert t_50k <= 0.30, f"https_ats_sp_50k too slow: {t_50k:.4f}s (8k={t_8k:.4f}s)"


def test_sanitizer_wave3_regressions() -> None:
    tok = _join("Zk9", "Lm8", "Pq7", "Rs6", "Tv5", "Wx4")
    red = _join("[RED", "ACTED]")
    rr = _join("[[RED", "ACTED]]")
    slack_real_tail = _join("123456789012", "-", "123456789012", "-", "AbCdEfGhIjKlMnOpQrStUvWx")
    slack_short_tail = _join("123456789012", "-", "AbCdEfGhIjKlMnOp")
    xoxb_synth = _join("xo", "xb-", "1234567890", "-", tok)
    xoxb_real = _join("xo", "xb-", slack_real_tail)
    xoxp_tok = _join("xo", "xp-", slack_real_tail)
    xoxa_tok = _join("xo", "xa-", slack_short_tail)
    xoxr_tok = _join("xo", "xr-", slack_short_tail)
    xoxs_tok = _join("xo", "xs-", slack_short_tail)
    age_41 = _join("AGE-", "SECRET-", "KEY-1", "Q" * 20, "Z" * 20)
    age_59 = _join("AGE-", "SECRET-", "KEY-1", "Q" * 29, "Z" * 29)

    probes: list[tuple[str, str, str]] = [
        ("slack_xoxb_synth", xoxb_synth, tok),
        ("slack_xoxb_real", xoxb_real, "AbCdEfGhIjKlMnOp"),
        ("slack_xoxp", xoxp_tok, "AbCdEfGhIjKlMnOp"),
        ("slack_xoxa", xoxa_tok, "AbCdEfGhIjKlMnOp"),
        ("slack_xoxr", xoxr_tok, "AbCdEfGhIjKlMnOp"),
        ("slack_xoxs", xoxs_tok, "AbCdEfGhIjKlMnOp"),
        ("key_slack_xoxb", _join("k", "ey=", xoxb_real), "AbCdEfGhIjKlMnOp"),
        ("tok_slack_xoxb", _join("tok", "en=", xoxb_synth), tok),
        ("json_slack_xoxb", _join('{"tok', 'en":"', xoxb_real, '"}'), "AbCdEfGhIjKlMnOp"),
        ("age_secret_41", age_41, "Q" * 15),
        ("age_secret_59", age_59, "Q" * 15),
        ("key_age_secret", _join("k", "ey=", age_59), "Q" * 15),
        ("ppk_v3_r_only_hdrless", _join("Private-Lines: 1", r"\r", "AAAA", tok, r"\r", "Private-Body"), tok),
        ("ppk_v3_r_only_no_end", _join("Private-Lines: 1", r"\r", "AAAA", tok), tok),
        ("discord_rel_v9", _join("/api/v9/webhooks/", "123456789012345678/", tok), tok),
        ("discord_rel_v10", _join("/api/v10/webhooks/", "123456789012345678/", tok), tok),
        ("discord_rel_unver", _join("/api/webhooks/", "123456789012345678/", tok), tok),
        ("red_slash_nosp_red_sp", _join(red, "/", red, " ", tok), tok),
        ("dbl_slash_eq_red_sp", _join("//=", red, " ", tok), tok),
        ("dbl_slash_sp_eq_red_sp", _join("// =", red, " ", tok), tok),
        ("tok_eq_dbl_slash_eq_red_sp", _join("tok", "en=//=", red, " ", tok), tok),
        ("eq_dbl_slash_eq_red_sp", _join("=//=", red, " ", tok), tok),
        ("tok_eq_dbl_slash_red_red_nosp", _join("tok", "en=//", red, red, " ", tok), tok),
        ("eq_dbl_slash_red_red_nosp", _join("=//", red, red, " ", tok), tok),
        ("eq_dbl_slash_sp_red_red_nosp", _join("=// ", red, red, " ", tok), tok),
        ("tok_eq_dbl_slash_eq_red_red", _join("tok", "en=//=", red, " ", red, " ", tok), tok),
        ("tok_eq_red_at_slash_short", _join("tok", "en=", red, " @/", "abc"), "abc"),
        ("tok_eq_red_dbl_slash_short", _join("tok", "en=", red, " //", "abc"), "abc"),
        ("slash_only_pw_bare_mid", _join("user/", tok, "/@example.com"), tok),
        ("https_sp_at_both", _join("https:// ", tok, " @example.com"), tok),
        ("https_sp_at_user_colon", _join("https:// alice: ", tok, " @example.com"), tok),
        ("https_sp_at_slash", _join("https:// ", tok, " @/path"), tok),
        ("https_sp_at_dbl_red", _join("https:// ", rr, " @example.com"), "[[RED"),
    ]
    for name, payload, secret in probes:
        once = mod._sanitize_diagnostic(payload)
        twice = mod._sanitize_diagnostic(once)
        assert secret not in once, f"leaked {name}: {once!r}"
        assert twice == once, f"idempotency failed {name}: {once!r} -> {twice!r}"
        assert red in once, f"missing redaction marker {name}: {once!r}"

    # Verify benign tokens, @mentions, repo refs, paths, and Slack-like short prefixes stay intact.
    preserved = [
        _join("xo", "xb-short"),
        _join("AGE-", "SECRET-", "KEY-short"),
        "visit https://example.com @mention",
        "visit https://foo:8080 @alice",
        "updated my-org/my-repo@v1.0.0 ok",
        _join("adb push ", red, " /sdcard/foo"),
        _join("https://", red, "/file.py"),
        _join("/tmp/", red, "/report.txt"),
        _join("https://", red, "@/path"),
    ]
    for sample in preserved:
        assert mod._sanitize_diagnostic(sample) == sample

    assert mod._sanitize_diagnostic(_join("tok", "en=foo bar")) == _join("tok", "en=", red, " bar")
    assert mod._sanitize_diagnostic(_join("k", "ey=", xoxb_real)) == _join("k", "ey=", red)
    assert mod._sanitize_diagnostic(_join("https://", red, "@", red, "@host")) == _join("https://", red, "@host")
    assert mod._sanitize_diagnostic(_join("https://", red, "@foo@host")) == _join("https://", red, "@host")

    bare_at_50k = "https://" + "@" * 50_000
    t0 = time.perf_counter()
    bare_out = mod._sanitize_diagnostic(bare_at_50k, max_len=200_000)
    bare_elapsed = time.perf_counter() - t0
    assert mod._sanitize_diagnostic(bare_out, max_len=200_000) == bare_out
    assert bare_elapsed <= 0.30, f"https_bare_at_50k too slow: {bare_elapsed:.4f}s"
