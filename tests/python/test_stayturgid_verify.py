"""Tests for ansible_collections/stayturgid/fleet's stayturgid_verify module.

Covers:
- CHECK_MAP eager-evaluation regression check (all keys callable at import time).
- Strict input validation guards (text, int, timeout, path, HOME env, cmd, pid, checks).
- Safe non-symlink bounded file I/O (O_NOFOLLOW | O_NONBLOCK, S_ISREG, size caps, replacement decode).
- Subprocess hardening (explicit timeout, start_new_session + killpg grandchild reap, bounded UTF-8 output).
- AnsibleModule main() contract, check_mode, strict fail_json, and diagnostic sanitization.
- O(N), idempotent diagnostic sanitizer across 24/24 ANSI/control/bidi/surrogate classes,
  secret classes, benign preservation, non-splitting truncation, and 50k-char timing budgets.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

import pytest

_REPO = Path(__file__).resolve().parents[2]
_MOD = _REPO / "ansible_collections/stayturgid/fleet/plugins/modules/stayturgid_verify.py"
_spec = importlib.util.spec_from_file_location("stayturgid_verify", _MOD)
assert _spec is not None
sv = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(sv)


def _join(*parts: str) -> str:
    return "".join(parts)


def _b64_der(hex_prefix: str, total_len: int) -> str:
    raw_b64 = base64.b64encode(bytes.fromhex(hex_prefix)).decode("ascii").rstrip("=")
    pad = "A" * max(0, total_len - len(raw_b64))
    return raw_b64 + pad


class _ExitJson(Exception):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__("exit_json")
        self.payload = payload


class _FailJson(Exception):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__(payload.get("msg", "fail_json"))
        self.payload = payload


def _make_fake_module_cls(params: dict[str, Any], check_mode: bool = False) -> type:
    class _FakeModule:
        def __init__(self, argument_spec: dict[str, Any], supports_check_mode: bool = False) -> None:
            assert supports_check_mode is True
            assert set(argument_spec) == {"checks", "strict"}
            self.params = params
            self.check_mode = check_mode

        def exit_json(self, **kwargs: Any) -> None:
            raise _ExitJson(kwargs)

        def fail_json(self, **kwargs: Any) -> None:
            raise _FailJson(kwargs)

    return _FakeModule


def test_check_map_fully_populated_with_callables() -> None:
    expected_keys = {
        "sshd",
        "bootloop",
        "shell5555",
        "shizuku",
        "repair_log",
        "watchdog",
        "termux_api",
        "mirror",
        "sshd_config",
        "overlay_perms",
        "write_settings",
        "tailscale_vpn",
        "scripts_match",
        "wireless_debugging",
    }
    assert set(sv.CHECK_MAP) == expected_keys
    for key, fn in sv.CHECK_MAP.items():
        assert callable(fn), f"CHECK_MAP[{key!r}] is not callable: {fn!r}"


# ── Input validation guards ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "bad_text",
    [
        "",
        "a\x00b",
        "a\x07b",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\x1bb",
        "a\x7fb",
        "a\x85b",
        "a\x9bb",
        "a\u202eb",
        "a\u2066b",
        "a\u200fb",
        "a\u061cb",
        "a\u2028b",
        "a\ufeffb",
        "a\ud800b",
        "x" * 4097,
        "\u00e9" * 2049,  # 4098 UTF-8 bytes
    ],
)
def test_validate_text_rejects_bad_inputs(bad_text: str) -> None:
    with pytest.raises(ValueError):
        sv._validate_text(bad_text, "field", max_len=4096)


def test_validate_text_rejects_non_string() -> None:
    for val in (None, 123, b"abc", ["a"]):
        with pytest.raises(ValueError):
            sv._validate_text(val, "field")


def test_validate_int_rejects_bool_and_bounds() -> None:
    assert sv._validate_int(5, "n", min_val=1, max_val=10) == 5
    for bad in (True, False, 1.5, "5", 0, 11):
        with pytest.raises(ValueError):
            sv._validate_int(bad, "n", min_val=1, max_val=10)


def test_validate_timeout_guards() -> None:
    assert sv._validate_timeout(5) == 5.0
    assert sv._validate_timeout(0.25) == 0.25
    for bad in (True, False, 0, -1, float("nan"), float("inf"), float("-inf"), 121, "8", None):
        with pytest.raises(ValueError):
            sv._validate_timeout(bad)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "relative/path",
        "/tmp/../etc/hostname",
        "/tmp/bad\x00name",
        "/tmp/bad\nname",
        "/tmp/bad\u202ename",
        "/tmp/bad\ud800name",
        "/" + "a" * 4096,
    ],
)
def test_validate_path_rejects_traversal_and_bad_chars(bad_path: str) -> None:
    with pytest.raises(ValueError):
        sv._validate_path(bad_path)


def test_validate_home_env_limits() -> None:
    assert sv.MAX_HOME_LEN == 4096
    sv._validate_home_env({"HOME": "/" + "h" * 4095})
    for bad_home in (
        "",
        "/" + "h" * 4096,
        "/" + "\u00e9" * 2048,  # 4097 UTF-8 bytes
        "/bad\x00dir",
        "/bad\ndir",
        "/bad\u202edir",
        "/bad\ud800dir",
    ):
        with pytest.raises(ValueError):
            sv._validate_home_env({"HOME": bad_home})


def test_validate_cmd_guards() -> None:
    assert sv._validate_cmd(["echo", "ok"]) == ["echo", "ok"]
    for bad in ([], "echo ok", b"echo", [123], ["echo", "a\x00b"], ["echo", "a\ud800b"], ["a"] * 129):
        with pytest.raises(ValueError):
            sv._validate_cmd(bad)


@pytest.mark.parametrize("bad_pid", ["", "0", "01", "-9", "--help", "12abc", "2147483648", "12\n34", "\x1b[31m12"])
def test_validate_pid_rejects_invalid(bad_pid: str) -> None:
    with pytest.raises(ValueError):
        sv._validate_pid(bad_pid)


def test_validate_pid_accepts_valid() -> None:
    assert sv._validate_pid(" 42\n") == "42"
    assert sv._validate_pid("2147483647") == "2147483647"


def test_validate_checks_guards() -> None:
    assert sv._validate_checks(["sshd", "bootloop"]) == ["sshd", "bootloop"]
    for bad in ("sshd", 123, ["a"] * 129, [""], [1], ["ok\x00bad"], ["ok\u202ebad"], ["a" * 65]):
        with pytest.raises(ValueError):
            sv._validate_checks(bad)


# ── Safe I/O guards ──────────────────────────────────────────────────────────


def test_safe_file_io_rejects_symlink_fifo_dir_and_oversize(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_bytes(b"hello\xffworld")
    assert sv._read_file_text(str(real), max_bytes=64) == "hello\ufffdworld"
    assert sv._file_hash(str(real)) == hashlib.sha256(b"hello\xffworld").hexdigest()

    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        sv._read_file_bytes(str(link), max_bytes=64)
    assert sv._file_hash(str(link)) is None

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError):
        sv._read_file_bytes(str(fifo), max_bytes=64)
    assert sv._file_hash(str(fifo)) is None

    subdir = tmp_path / "dir"
    subdir.mkdir()
    with pytest.raises(ValueError):
        sv._read_file_bytes(str(subdir), max_bytes=64)
    assert sv._file_hash(str(subdir)) is None

    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 100)
    with pytest.raises(ValueError):
        sv._read_file_bytes(str(big), max_bytes=50)


def test_check_bootloop_rejects_symlink_and_invalid_pidfile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stg = tmp_path / "stg"
    run_dir = stg / "run"
    run_dir.mkdir(parents=True)
    monkeypatch.setattr(sv, "STG", str(stg))

    pidfile = run_dir / "bootloop.pid"
    target = tmp_path / "other"
    target.write_text("42\n", encoding="utf-8")
    pidfile.symlink_to(target)
    ok, detail = sv.check_bootloop()
    assert ok is False and "invalid" in detail

    pidfile.unlink()
    pidfile.write_text("-9\n", encoding="utf-8")
    ok2, detail2 = sv.check_bootloop()
    assert ok2 is False and "invalid" in detail2

    pidfile.write_text("x" * 128, encoding="utf-8")
    ok3, detail3 = sv.check_bootloop()
    assert ok3 is False and "invalid" in detail3

    called: list[list[str]] = []

    def _fake_run(cmd: list[str], **kw: Any) -> tuple[int, str, str]:
        called.append(list(cmd))
        return 0, "", ""

    monkeypatch.setattr(sv, "_run", _fake_run)
    pidfile.write_text("4242\n", encoding="utf-8")
    ok4, detail4 = sv.check_bootloop()
    assert ok4 is True and "4242" in detail4
    assert called == [["kill", "-0", "4242"]]


def test_check_logs_reject_symlinks_and_accept_fresh_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stg = tmp_path / "stg"
    logs = stg / "logs"
    logs.mkdir(parents=True)
    shared_logs = stg / "shared" / "logs"
    shared_logs.mkdir(parents=True)
    monkeypatch.setattr(sv, "STG", str(stg))

    target = tmp_path / "real.log"
    target.write_text("ok", encoding="utf-8")

    repair_log = logs / "repair.log"
    repair_log.symlink_to(target)
    ok, detail = sv.check_repair_log()
    assert ok is False and "invalid" in detail

    repair_log.unlink()
    repair_log.write_text("ok", encoding="utf-8")
    ok2, detail2 = sv.check_repair_log()
    assert ok2 is True and "fresh" in detail2

    watchdog_log = shared_logs / "watchdog.log"
    watchdog_log.symlink_to(target)
    ok3, detail3 = sv.check_watchdog()
    assert ok3 is False and "stale or missing" in detail3

    watchdog_log.unlink()
    watchdog_log.write_text("ok", encoding="utf-8")
    ok4, detail4 = sv.check_watchdog()
    assert ok4 is True and "fresh" in detail4


def test_check_mirror_and_sshd_config_safe_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prefix = tmp_path / "usr"
    apt_dir = prefix / "etc" / "apt"
    ssh_dir = prefix / "etc" / "ssh"
    apt_dir.mkdir(parents=True)
    ssh_dir.mkdir(parents=True)
    monkeypatch.setattr(sv, "TERMUX_PREFIX", str(prefix))

    target = tmp_path / "t"
    target.write_text("packages-cf.termux.dev\nPerSourcePenalties no\n", encoding="utf-8")

    sources = apt_dir / "sources.list"
    sources.symlink_to(target)
    assert sv.check_mirror() == (False, "sources.list invalid")
    sources.unlink()
    sources.write_bytes(b"\xff deb https://packages-cf.termux.dev/ stable main\n")
    ok, msg = sv.check_mirror()
    assert ok is True and "packages-cf.termux.dev" in msg

    sshd_cfg = ssh_dir / "sshd_config"
    sshd_cfg.symlink_to(target)
    assert sv.check_sshd_config() == (False, "sshd_config invalid")
    sshd_cfg.unlink()
    sshd_cfg.write_bytes(b"PerSourcePenalties no\n\xfe\n")
    assert sv.check_sshd_config() == (True, "PerSourcePenalties disabled")


# ── Subprocess hardening ─────────────────────────────────────────────────────


def test_run_reaps_process_group_on_timeout(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    script = f"sleep 30 & echo $! > {pid_file}; sleep 30"
    start = time.monotonic()
    rc, out, err = sv._run(["sh", "-c", script], timeout=0.25)
    elapsed = time.monotonic() - start
    assert (rc, out, err) == (124, "", "timeout")
    assert elapsed < 3.0
    if pid_file.exists():
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 1.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        if alive:
            os.kill(gc_pid, signal.SIGKILL)
        assert not alive, f"grandchild pid {gc_pid} survived timeout reap"


def test_run_bounded_output_and_utf8_replace() -> None:
    # Emit > MAX_OUTPUT_BYTES ending with multi-byte UTF-8 and an invalid byte.
    py_code = (
        "import sys; "
        "sys.stdout.buffer.write(b'\\xff' + b'a' * 300000); "
        "sys.stderr.buffer.write(b'\\xe2\\x82\\xac' * 100); "
        "sys.stdout.buffer.flush(); sys.stderr.buffer.flush()"
    )
    rc, out, err = sv._run([sys.executable, "-c", py_code], timeout=5)
    assert rc == 0
    assert len(out.encode("utf-8")) <= sv.MAX_OUTPUT_BYTES + 4
    assert out.startswith("\ufffd")
    assert err == "\u20ac" * 100


def test_decode_utf8_bounded_does_not_split_multibyte_char() -> None:
    raw = ("ok" + "\u20ac").encode("utf-8")  # 2 + 3 bytes
    assert sv._decode_utf8_bounded(raw[:4]) == "ok"
    assert sv._decode_utf8_bounded(raw[:3]) == "ok"
    assert sv._decode_utf8_bounded(raw) == "ok\u20ac"
    raw4 = ("x" + "\U0001f600").encode("utf-8")  # 1 + 4 bytes
    assert sv._decode_utf8_bounded(raw4[:4]) == "x"
    assert sv._decode_utf8_bounded(raw4) == "x\U0001f600"


def test_run_missing_cmd_and_empty_env_and_bad_home() -> None:
    assert sv._run(["/no/such/stayturgid/binary"], timeout=2) == (127, "", "command not found")
    rc, out, _ = sv._run([sys.executable, "-c", "import os; print(os.environ.get('FOO', 'MISSING'))"], env={})
    assert rc == 0 and out.strip() == "MISSING"
    with pytest.raises(ValueError):
        sv._run([sys.executable, "-c", "pass"], env={"HOME": "/" + "h" * 5000})
    with pytest.raises(ValueError):
        sv._shell("", timeout=2)
    with pytest.raises(ValueError):
        sv._shell("echo ok", timeout=True)


# ── Check output & main() contract ───────────────────────────────────────────


def test_check_shell5555_and_wireless_debugging_sanitize_output(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _join("gh", "p_", "A1b2C3", "d4E5f6", "G7h8I9", "j0K1l2")
    monkeypatch.setattr(
        sv,
        "_run",
        lambda cmd, **kw: (0, "", "") if cmd[1] == "connect" else (1, f"\x1b[31m{secret}\x1b[0m", ""),
    )
    ok, detail = sv.check_shell5555()
    assert ok is False
    assert secret not in detail
    assert "\x1b" not in detail
    assert "[REDACTED]" in detail

    hdr = _join("Bea", "rer ", "tok98", "7654", "3210")
    monkeypatch.setattr(sv, "_shell", lambda cmd, **kw: (1, f"\u202e{hdr}", ""))
    ok2, detail2 = sv.check_wireless_debugging()
    assert ok2 is False
    assert _join("tok98", "7654", "3210") not in detail2
    assert "\u202e" not in detail2
    assert "[REDACTED]" in detail2


def test_main_contract_check_mode_strict_and_sanitization(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sv,
        "AnsibleModule",
        _make_fake_module_cls({"checks": ["scripts_match", "unknown_x"], "strict": False}, check_mode=True),
    )
    with pytest.raises(_ExitJson) as ex:
        sv.main()
    p = ex.value.payload
    assert p["changed"] is False
    assert p["passed"] == 1
    assert p["failed_count"] == 1
    assert p["total"] == 2
    assert p["healthy"] is False
    assert p["results"]["scripts_match"]["ok"] is True
    assert p["results"]["unknown_x"] == {"ok": False, "detail": "unknown check"}

    # Strict mode returns fail_json with documented keys and sanitized crashed detail.
    secret = _join("xo", "xb-", "123456", "-abcdef", "-987654")
    monkeypatch.setitem(
        sv.CHECK_MAP, "scripts_match", lambda: (_ for _ in ()).throw(RuntimeError(f"\x1b[31m{secret}\x1b[0m"))
    )
    monkeypatch.setattr(sv, "AnsibleModule", _make_fake_module_cls({"checks": ["scripts_match"], "strict": True}))
    with pytest.raises(_FailJson) as fx:
        sv.main()
    fp = fx.value.payload
    assert fp["passed"] == 0 and fp["failed_count"] == 1 and fp["total"] == 1 and fp["healthy"] is False
    assert secret not in fp["results"]["scripts_match"]["detail"]
    assert "\x1b" not in fp["results"]["scripts_match"]["detail"]
    assert "[REDACTED]" in fp["results"]["scripts_match"]["detail"]

    # Malformed check name and non-bool strict fail cleanly.
    monkeypatch.setattr(sv, "AnsibleModule", _make_fake_module_cls({"checks": ["bad\x00chk"], "strict": False}))
    with pytest.raises(_FailJson):
        sv.main()

    monkeypatch.setattr(sv, "AnsibleModule", _make_fake_module_cls({"checks": [], "strict": "yes"}))
    with pytest.raises(_FailJson):
        sv.main()


# ── Sanitizer: 24/24 ANSI / control / bidi / surrogate probes ────────────────


def test_sanitizer_strips_24_ansi_and_control_classes() -> None:
    probes = [
        ("csi_sgr", "\x1b[31mERR\x1b[0m", "ERR"),
        ("csi_truecolor", "\x1b[38;2;255;0;0mERR\x1b[0m", "ERR"),
        ("csi_colon_subparam", "\x1b[38:2::255:0:0mERR\x1b[0m", "ERR"),
        ("csi_priv_mode", "\x1b[?25lERR\x1b[?25h", "ERR"),
        ("csi_bracket_paste", "\x1b[?2004hERR\x1b[?2004l", "ERR"),
        ("csi_cup", "\x1b[10;20HERR", "ERR"),
        ("csi_el", "\x1b[2KERR", "ERR"),
        ("c1_csi", "\x9b31mERR\x9b0m", "ERR"),
        ("osc0_bel", "\x1b]0;title\x07ERR", "ERR"),
        ("osc52_st", "\x1b]52;c;AAAA\x1b\\ERR", "ERR"),
        ("osc8_link", "\x1b]8;;https://example.invalid\x07ERR\x1b]8;;\x07", "ERR"),
        ("c1_osc", "\x9d0;title\x9cERR", "ERR"),
        ("osc_unterm_nl", "\x1b]0;unterminated\nERR", "\nERR"),
        ("dcs_st", "\x1bP+q436f\x1b\\ERR", "ERR"),
        ("c1_dcs", "\x90+q436f\x9cERR", "ERR"),
        ("sos_st", "\x1bXpayload\x1b\\ERR", "ERR"),
        ("c1_sos", "\x98payload\x9cERR", "ERR"),
        ("pm_st", "\x1b^payload\x1b\\ERR", "ERR"),
        ("c1_pm", "\x9epayload\x9cERR", "ERR"),
        ("apc_st", "\x1b_payload\x1b\\ERR", "ERR"),
        ("c1_apc", "\x9fpayload\x9cERR", "ERR"),
        ("nf_charset", "\x1b(B\x1b#8\x1b%GERR", "ERR"),
        ("fp_fe_fs", "\x1b7\x1b8\x1b=\x1b>\x1bc\x1bM\x1bDERR", "ERR"),
        (
            "ctrl_bidi_surrogate",
            "\x00\x07\x08\x0b\x0c\x18\x1a\x1b\x7f\x85\x8e\x8f\u00ad\u061c\u200b\u200e\u200f\u202a\u202e\u2066\u2069\ufeff\ud800\udfffERR",
            "ERR",
        ),
    ]
    assert len(probes) == 24
    for name, raw, expected in probes:
        once = sv._sanitize_diag(raw)
        twice = sv._sanitize_diag(once)
        assert once == expected, f"{name}: got {once!r}, want {expected!r}"
        assert twice == once, f"{name}: not idempotent ({once!r} != {twice!r})"

    # ANSI split secret must still be redacted once escapes are stripped.
    obf = _join("Bea", "\x1b[31m", "rer ", "\x1b[0m", "my", "Secret", "999")
    res = sv._sanitize_diag(obf)
    assert "mySecret999" not in res and "[REDACTED]" in res
    assert sv._sanitize_diag(res) == res

    # Line separators U+2028/U+2029 and CR normalize to LF.
    assert sv._sanitize_diag("a\u2028b\u2029c\r\nd\re") == "a\nb\nc\nd\ne"


# ── Sanitizer: secret classes, preservation, and idempotence ─────────────────


def test_sanitizer_secrets_and_idempotence() -> None:
    pem_hdr = _join("-----", "BEGIN ", "OPENSSH ", "PRIVATE KEY", "-----")
    pem_ftr = _join("-----", "END ", "OPENSSH ", "PRIVATE KEY", "-----")
    pem_body = "b3BlbnNzaC1rZXktdjEAAAA"
    ppk_lines_k = _join("Priv", "ate-Lines")
    ppk_mac_k = _join("Priv", "ate-MAC")
    ppk_hash_k = _join("Priv", "ate-Hash")
    argon_k = _join("Arg", "on2-Salt")

    der_rsa = _b64_der("308204be02010030", 80)
    der_ec = _b64_der("3081870201003013", 80)
    der_ed = _b64_der("302e020100300506", 64)
    x509_cert = _b64_der("308203563082023e", 80)

    slack_wh_short = _join("https://", "hooks.", "slack", ".com/", "services/", "T00001/", "B00002/", "abcdefghijkl")
    slack_wh_bare = _join("services/", "T00001/", "B00002/", "1234567890ab")
    disc_v = _join("https://", "dis", "cord", ".com/api/v10/web", "hooks/", "123456789/", "tok_abc123def456")
    disc_bare = _join("/v9/web", "hooks/", "987654321/", "xyz_token_99")
    disc_plain = _join("/web", "hooks/", "11223344/", "plain_tok_88")

    gh_tok = _join("gh", "p_", "123456", "7890ab", "cdef12", "3456")
    aws_tok = _join("AK", "IA", "01234", "56789", "ABCDEF")
    jwt_tok = _join("ey", "JhbGci", "OiJIUzI1NiJ9.", "ey", "JzdWIi", "OiIxMjM0NTY3ODkwIn0.", "sigPart", "1234")
    sl_tok = _join("xox", "b-", "123456", "-abcdef", "-987654")
    ts_tok = _join("ts", "key-auth-", "01234", "56789", "abcd", "efGH")

    ovh_app_h = _join("X-Ov", "h-Application: ", "ovhAppSecret1")
    ovh_con_h = _join("X-Ov", "h-Consumer: ", "ovhConSecret2")
    ovh_sig_h = _join("X-Ov", "h-Signature: ", "$1$ovhSigSecret3")
    nocolon_h = _join("X-Auth-", "Tok", "en ", "rawHdrSecret99")
    crlf_real = _join("ok\r\n", "Author", "ization: ", "Bea", "rer ", "crlfRealTok1\r\nnext")
    crlf_esc = _join("ok\\r\\n", "X-Api-", "Key: ", "crlfEscTok2\\r\\nnext")

    env_tok = _join("API_", "TOK", "EN=", "envValSecret1")
    env_exp = _join("export ", "CLIENT_", "SEC", "RET=", '"expValSecret2". ')
    yaml_pw = _join("db_", "pass", "word: ", "yamlValSecret3\rnext")
    json_tok = json.dumps({_join("access_", "tok", "en"): "jsonTokVal4", _join("pass", "word"): "jsonPwVal5"})
    json_bs = (
        '{"'
        + _join("pass", "word")
        + '":"'
        + 'valWith\\"quote'
        + '","'
        + _join("tok", "en")
        + '":"'
        + "valEnd\\\\"
        + '"}'
    )
    json_esc = _join('\\"', "tok", "en", '\\":\\"', "escTokVal6", '\\"')
    json_esc2 = _join('\\\\\\"', "pass", "word", '\\\\\\":\\\\\\"', "escPwVal7", '\\\\\\"')

    cli_u_att = _join("curl ", "-u", "usr:attPass8", " https://example.invalid")
    cli_u_sp = _join("curl ", "-u ", "usr:spPass9", " https://example.invalid")
    cli_u_tok = _join("curl -fsSL ", "-u ", "curlOnlyTok10", " https://example.invalid")
    cli_long = _join("tool --", "pass", "word=", '"cliLongPw11". ')

    prose_b = _join("sent ", "bea", "rer ", "proseBearer12. Retrying")
    prose_t = _join("failed with ", "tok", "en ", "proseTok_13. Retrying")
    prose_is = _join("the ", "pass", "word is ", "proseIsPw14. Done")
    trail_q = _join("MY_", "SEC", "RET=", '"trailQSec15". Next')
    trail_u = _join("MY_", "TOK", "EN=", "trailUSec16. Next")

    https_sp_at = _join("https:// ", "spAtSec17", " @example.invalid/api")
    https_sp_at2 = _join("https://", "u1:p1Sec18", " @example.invalid/api")
    dbl_eq_at = _join("https://=", "eqAtSec19", " @example.invalid/api")
    dbl_eq_red = _join("//=", "[REDACTED] ", "tailKeep")
    dbl_eq_tok = _join("//=", "eqBareSec20", " next")
    dbl_eq_red_at = _join("https://=", "[REDACTED] ", "u2:p2Sec21", "@example.invalid/api")

    red_at_bare = _join("[REDACTED]@", "bareTokSec22")
    red_at_dot = _join("[REDACTED]@", "bareTokSec23.")
    double_at = _join("u3:p3Sec24", "@", "p4Sec25", "@db.example.invalid/app")

    pct_1 = _join("u4:p4Sec26", "%40", "db.example.invalid/app")
    pct_2 = _join("u5%3Ap5Sec27", "@", "db.example.invalid/app")
    pct_3 = _join("u6%253Ap6Sec28", "%2540", "db.example.invalid/app")
    pct_4 = _join("tokSec29", "%40", "db.example.invalid%2fapi")
    pct_5 = _join("u7:p7Sec30", "%40", "midSec31@db.example.invalid/app")
    pct_6 = _join("u8:p8Sec32", "@", "midSec33%40db.example.invalid/app")

    qs = _join("https://example.invalid/x?", "tok", "en=qsSec34&ok=1")

    probes: list[tuple[str, str, list[str], list[str]]] = [
        ("pem_closed", f"{pem_hdr}\r\n{pem_body}\r\n{pem_ftr}", [pem_body], ["[REDACTED]"]),
        ("pem_trunc", f"err {pem_hdr}\r{pem_body}", [pem_body], ["[REDACTED]"]),
        (
            "ppk_cr",
            f"{ppk_lines_k}: 2\rbodyLineA1\rbodyLineB2\r{ppk_mac_k}: macHex3\r{ppk_hash_k}: hHex4\r{argon_k}: salt5",
            ["bodyLineA1", "bodyLineB2", "macHex3", "hHex4", "salt5"],
            [ppk_lines_k, "[REDACTED]"],
        ),
        ("der_b64_pkcs8_80", f"key={der_rsa}", [der_rsa], ["key=[REDACTED]"]),
        ("der_ec_pkcs8", der_ec, [der_ec], ["[REDACTED]"]),
        ("der_ed_pkcs8", der_ed, [der_ed], ["[REDACTED]"]),
        ("slack_wh_short", slack_wh_short, ["T00001", "abcdefghijkl"], ["services/[REDACTED]"]),
        ("slack_wh_bare", slack_wh_bare, ["T00001", "1234567890ab"], ["services/[REDACTED]"]),
        ("discord_v10", disc_v, ["123456789", "tok_abc123def456"], ["/webhooks/[REDACTED]"]),
        ("discord_v9", disc_bare, ["987654321", "xyz_token_99"], ["/webhooks/[REDACTED]"]),
        ("discord_plain", disc_plain, ["11223344", "plain_tok_88"], ["/webhooks/[REDACTED]"]),
        ("well_known_gh", gh_tok, [gh_tok], ["[REDACTED]"]),
        ("well_known_aws", aws_tok, [aws_tok], ["[REDACTED]"]),
        ("well_known_jwt", jwt_tok, [jwt_tok], ["[REDACTED]"]),
        ("well_known_slack", sl_tok, [sl_tok], ["[REDACTED]"]),
        ("well_known_ts", ts_tok, [ts_tok], ["[REDACTED]"]),
        (
            "ovh_headers",
            f"{ovh_app_h}\n{ovh_con_h}\n{ovh_sig_h}",
            ["ovhAppSecret1", "ovhConSecret2", "ovhSigSecret3"],
            ["[REDACTED]"],
        ),
        ("hdr_x_auth_token_nocolon", nocolon_h, ["rawHdrSecret99"], ["[REDACTED]"]),
        ("crlf_hdr_real", crlf_real, ["crlfRealTok1"], ["\n", "[REDACTED]", "next"]),
        ("crlf_hdr_esc", crlf_esc, ["crlfEscTok2"], ["\\r\\n", "[REDACTED]", "next"]),
        ("env_tok", env_tok, ["envValSecret1"], ["[REDACTED]"]),
        ("env_export_tok", env_exp, ["expValSecret2"], ['"[REDACTED]". ']),
        ("yaml_pw", yaml_pw, ["yamlValSecret3"], ["[REDACTED]\nnext"]),
        ("json_tok_pw", json_tok, ["jsonTokVal4", "jsonPwVal5"], ['"[REDACTED]"']),
        ("json_escaped_inner", json_bs, ["valWith", "valEnd"], ['"[REDACTED]"']),
        ("json_esc_kv", json_esc, ["escTokVal6"], ['\\"[REDACTED]\\"']),
        ("json_esc_kv2", json_esc2, ["escPwVal7"], ['\\\\\\"[REDACTED]\\\\\\"']),
        ("cli_u", cli_u_att, ["usr:attPass8"], ["-u[REDACTED]"]),
        ("cli_u_spaced", cli_u_sp, ["usr:spPass9"], ["-u [REDACTED]"]),
        ("cli_u_curl_tok", cli_u_tok, ["curlOnlyTok10"], ["-u [REDACTED]"]),
        ("cli_long_flag", cli_long, ["cliLongPw11"], ['"[REDACTED]". ']),
        ("prose_bearer", prose_b, ["proseBearer12"], ["[REDACTED]. Retrying"]),
        ("prose_tok", prose_t, ["proseTok_13"], ["[REDACTED]. Retrying"]),
        ("prose_is", prose_is, ["proseIsPw14"], ["[REDACTED]. Done"]),
        ("trail_q_dot_space", trail_q, ["trailQSec15"], ['"[REDACTED]". Next']),
        ("trail_u_dot_space", trail_u, ["trailUSec16"], ["[REDACTED]. Next"]),
        ("https_sp_at", https_sp_at, ["spAtSec17"], ["https://[REDACTED]@example.invalid/api"]),
        ("https_sp_at2", https_sp_at2, ["p1Sec18"], ["https://[REDACTED]@example.invalid/api"]),
        ("dbl_slash_eq_at", dbl_eq_at, ["eqAtSec19"], ["https://[REDACTED]@example.invalid/api"]),
        ("dbl_slash_eq_red_sp", dbl_eq_red, [], ["//=[REDACTED] tailKeep"]),
        ("dbl_slash_eq_tok", dbl_eq_tok, ["eqBareSec20"], ["//=[REDACTED] next"]),
        ("dbl_slash_eq_red_at", dbl_eq_red_at, ["p2Sec21"], ["[REDACTED]@example.invalid/api"]),
        ("red_at_bare_tok", red_at_bare, ["bareTokSec22"], ["[REDACTED]@[REDACTED]"]),
        ("red_at_bare_dot", red_at_dot, ["bareTokSec23"], ["[REDACTED]@[REDACTED]."]),
        ("double_at", double_at, ["p3Sec24", "p4Sec25"], ["[REDACTED]@db.example.invalid/app"]),
        ("pct_mixed_1", pct_1, ["p4Sec26"], ["[REDACTED]%40db.example.invalid/app"]),
        ("pct_mixed_2", pct_2, ["p5Sec27"], ["[REDACTED]@db.example.invalid/app"]),
        ("pct_mixed_3", pct_3, ["p6Sec28"], ["[REDACTED]%2540db.example.invalid/app"]),
        ("pct_mixed_4", pct_4, ["tokSec29"], ["[REDACTED]%40db.example.invalid%2fapi"]),
        ("pct_mixed_5", pct_5, ["p7Sec30", "midSec31"], ["[REDACTED]@db.example.invalid/app"]),
        ("pct_mixed_6", pct_6, ["p8Sec32", "midSec33"], ["[REDACTED]%40db.example.invalid/app"]),
        ("query_secret", qs, ["qsSec34"], ["[REDACTED]&ok=1"]),
    ]

    for name, raw, forbidden, required in probes:
        once = sv._sanitize_diag(raw)
        twice = sv._sanitize_diag(once)
        for bad in forbidden:
            assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
        for req in required:
            assert req in once, f"{name}: missing {req!r} in {once!r}"
        assert "\r" not in once, f"{name}: CR remained in {once!r}"
        assert twice == once, f"{name}: not idempotent ({once!r} != {twice!r})"

    # Benign diagnostics and public identifiers must be preserved verbatim.
    benign = [
        "sshd-session: u0_a601@pts/0",
        "alice@example.com",
        "git@github.com:org/repo",
        "adb -s localhost:5555 shell id -u",
        "git push -u origin main",
        "passed=14 failed_count=0 adb_wifi_enabled=0 result=1 token_count=5",
        "/data/data/com.termux/files/usr/bin/sshd",
        "packages-cf.termux.dev",
        "X-Auth-Token header is missing",
        _join("bea", "rer of bad news"),
        _join("tok", "en expired"),
        _join("pass", "word required"),
        "https://[REDACTED]@example.invalid/api",
        "[REDACTED]@example.invalid",
        "[REDACTED]@localhost",
        "https://example.invalid down; contact alice@example.invalid",
        x509_cert,
    ]
    for sample in benign:
        assert sv._sanitize_diag(sample) == sample, f"over-redacted benign sample: {sample!r}"


def test_sanitizer_bracket_collapse_and_truncate_safe() -> None:
    assert sv._sanitize_diag("[[REDACTED]]") == "[REDACTED]"
    assert sv._sanitize_diag("[[[REDACTED]]]") == "[REDACTED]"
    assert sv._sanitize_diag("[REDACTED][REDACTED]") == "[REDACTED]"
    assert sv._sanitize_diag("errs=[msg=[REDACTED]]") == "errs=[msg=[REDACTED]]"
    assert sv._sanitize_diag('arr=["[REDACTED]"]') == 'arr=["[REDACTED]"]'
    assert sv._truncate_safe("abc[REDACTED]xyz", 8) == "abc"
    assert sv._truncate_safe("abc[REDACTED]xyz", 13) == "abc[REDACTED]"
    assert sv._truncate_safe("a" + "e\u0301", 2) == "a"


def test_sanitizer_wave2_regressions() -> None:
    s = _join("SecTok", "9876", "54321")
    der_rsa_80 = _b64_der("308204be02010030", 80)
    ppk_v2 = _join("PuTTY-User-", "Key-File-2: ", "ssh-rsa")
    ppk_v3 = _join("PuTTY-User-", "Key-File-3: ", "ssh-ed25519")
    priv_lines = _join("Priv", "ate-Lines")
    priv_mac = _join("Priv", "ate-MAC")
    argon_salt = _join("Arg", "on2-Salt")
    age_41 = _join("AGE-", "SEC", "RET-KEY-1", "Q" * 41)
    age_59 = _join("AGE-", "SEC", "RET-KEY-1", "Q" * 59)
    age_low = _join("age-", "sec", "ret-key-1", "q" * 58)

    cases: list[tuple[str, str, list[str], list[str]]] = [
        (
            "ppk_esc_v2_n",
            _join(ppk_v2, "\\nEncryption: none\\n", priv_lines, ": 1\\nAAAA", s, "\\n", priv_mac, ": machex1"),
            [s, "machex1"],
            ["[REDACTED]"],
        ),
        (
            "ppk_esc_v2_rn",
            _join(
                ppk_v2, "\\r\\nEncryption: none\\r\\n", priv_lines, ": 1\\r\\nAAAA", s, "\\r\\n", priv_mac, ": machex2"
            ),
            [s, "machex2"],
            ["[REDACTED]"],
        ),
        (
            "ppk_esc_v2_r",
            _join(ppk_v2, "\\rEncryption: none\\r", priv_lines, ": 1\\rAAAA", s, "\\r", priv_mac, ": machex3"),
            [s, "machex3"],
            ["[REDACTED]"],
        ),
        (
            "ppk_esc_v3_r",
            _join(
                ppk_v3,
                "\\rEncryption: aes256-cbc\\r",
                argon_salt,
                ": salt9\\r",
                priv_lines,
                ": 1\\rAAAA",
                s,
                "\\r",
                priv_mac,
                ": machex4",
            ),
            [s, "salt9", "machex4"],
            ["[REDACTED]"],
        ),
        (
            "ppk_esc_v2_n_bad_tail",
            _join(ppk_v2, "\\nEncryption: none\\n", priv_lines, ": 1\\nAAAA", s, "\\nnot-a-mac-tail"),
            [s],
            ["[REDACTED]"],
        ),
        (
            "ppk_esc_v3_r_only",
            _join(ppk_v3, "\\rEncryption: none\\r", priv_lines, ": 1\\rAAAA", s),
            [s],
            ["[REDACTED]"],
        ),
        (
            "ppk_esc_quoted",
            _join('"', priv_lines, ": 1\\nAAAA", s, "\\n", priv_mac, ': machex5"'),
            [s, "machex5"],
            ["[REDACTED]"],
        ),
        ("der_key_80_rsa", f"key={der_rsa_80}", [der_rsa_80[:20]], ["key=[REDACTED]"]),
        ("der_key_80_generic", _join("key=", "MIIE", "B" * 76), ["B" * 20], ["key=[REDACTED]"]),
        ("der_key_100_generic", _join("key=", "MIIE", "B" * 96), ["B" * 20], ["key=[REDACTED]"]),
        ("der_key_80_eq", _join("key=", "MIIE", "B" * 75, "="), ["B" * 20], ["key=[REDACTED]"]),
        ("der_key_100_eq2", _join("key=", "MIIE", "B" * 94, "=="), ["B" * 20], ["key=[REDACTED]"]),
        ("age_41", age_41, ["Q" * 20], ["[REDACTED]"]),
        ("age_59", age_59, ["Q" * 20], ["[REDACTED]"]),
        ("age_lower", age_low, ["q" * 20], ["[REDACTED]"]),
        ("digest_standalone", _join("Digest ", 'username="a", ', 'response="', s, '"'), [s], ["Digest [REDACTED]"]),
        ("digest_unquoted", _join("Digest ", "username=a, ", "response=", s), [s], ["Digest [REDACTED]"]),
        (
            "digest_escaped",
            _join("Digest ", 'username=\\"a\\", ', 'response=\\"', s, '\\"'),
            [s],
            ["Digest [REDACTED]"],
        ),
        (
            "dbl_bracket_digest",
            _join("[[Digest ", 'username="a", ', 'response="', s, '"]]'),
            [s],
            ["[[Digest [REDACTED]]]"],
        ),
        (
            "dbl_bracket_auth_digest",
            _join("[[Author", "ization: Digest ", 'username="a", ', 'response="', s, '"]]'),
            [s],
            ["Digest [REDACTED]"],
        ),
        ("red_smug_at_slash", _join("[REDACTED]@", s, "/path"), [s], ["[REDACTED]@[REDACTED]/path"]),
        ("red_smug_at_slash_user", _join("user:[REDACTED]@", s, "/path"), [s], ["[REDACTED]@[REDACTED]/path"]),
        ("red_smug_slash_at", _join("[REDACTED]/", s, "@example.invalid"), [s], ["[REDACTED]@example.invalid"]),
        (
            "red_smug_pct_slash",
            _join("https://", "[REDACTED]%2f", s, "%40example.invalid/p"),
            [s, "[RE["],
            ["https://[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct252f_slash",
            _join("https://", "[REDACTED]%252f", s, "%2540example.invalid/p"),
            [s, "[REDA["],
            ["https://[REDACTED]%2540example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_upper",
            _join("https://", "[REDACTED]%2F", s, "%40example.invalid/p"),
            [s, "[RE["],
            ["https://[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_raw_at",
            _join("https://", "[REDACTED]%2f", s, "@example.invalid/p"),
            [s, "[RE["],
            ["https://[REDACTED]@example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_prefix",
            _join("https://", "[REDACTED]pre%2f", s, "%40example.invalid/p"),
            [s, "[REDAC["],
            ["https://[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_dbl",
            _join("https://", "[REDACTED]%2f%2f", s, "%40example.invalid/p"),
            [s, "[REDAC["],
            ["https://[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_bare",
            _join("[REDACTED]%2f", s, "%40example.invalid/p"),
            [s, "[RE["],
            ["[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_pct_slash_chained_floor",
            _join("[REDACTED]%2f", s, "@[REDACTED]%2f", s, "%40example.invalid/p"),
            [s, "[RE["],
            ["[REDACTED]@[REDACTED]%40example.invalid/p"],
        ),
        (
            "red_smug_tok_sp",
            _join("[REDACTED] ", s, " @example.invalid/path"),
            [s],
            ["[REDACTED]@example.invalid/path"],
        ),
        ("red_smug_tok_sp_no_slash", _join("[REDACTED] ", s, "@example.invalid"), [s], ["[REDACTED]@example.invalid"]),
        (
            "red_smug_tok_sp_uri",
            _join("https://", "[REDACTED] ", s, " @example.invalid/path"),
            [s],
            ["https://[REDACTED]@example.invalid/path"],
        ),
        (
            "red_smug_tok_sp_uri_slash",
            _join("https://", "[REDACTED] ", s, "/path"),
            [s],
            ["https://[REDACTED] [REDACTED]/path"],
        ),
        ("dbl_slash_eq_red_sp_tok", _join("//=", "[REDACTED] ", s), [s], ["//=[REDACTED] [REDACTED]"]),
        (
            "dbl_slash_eq_red_sp_at",
            _join("//=", "[REDACTED] ", s, " @example.invalid/p"),
            [s],
            ["//[REDACTED]@example.invalid/p"],
        ),
        (
            "eq_dbl_slash_rr_sp",
            _join("=//", "[REDACTED] ", "[REDACTED] ", s),
            [s],
            ["=//[REDACTED] [REDACTED] [REDACTED]"],
        ),
        (
            "eq_dbl_slash_rr_sp_uri",
            _join("https://=", "[REDACTED] ", "[REDACTED] ", s, " @example.invalid"),
            [s],
            ["https://[REDACTED]@example.invalid"],
        ),
        (
            "at_slash_bare_pct_uri",
            _join("https://", s, "%40example.invalid"),
            [s],
            ["https://[REDACTED]%40example.invalid"],
        ),
        (
            "at_slash_bare_pct_uri_dbl",
            _join("https://", s, "%2540example.invalid"),
            [s],
            ["https://[REDACTED]%2540example.invalid"],
        ),
        ("at_slash_bare_pct_slash", _join("https://alice/", s, "%40host"), [s], ["https://alice/[REDACTED]%40host"]),
        ("at_slash_bare_pct_empty_host", _join(s, "%40%2fpath"), [s], ["[REDACTED]%40%2fpath"]),
        ("at_slash_bare_pct_enc_slash", _join("a%2f", s, "%40host"), [s], ["a%2f[REDACTED]%40host"]),
        ("at_slash_bare_pct_colon_enc", _join("alice:pw%2f", s, "%40host"), ["pw", s], ["[REDACTED]%40host"]),
        ("at_slash_bare_raw_empty_host", _join(s, "@/path"), [s], ["[REDACTED]@/path"]),
        ("at_slash_bare_raw_slash", _join("alice/", s, "@example.invalid"), [s], ["alice/[REDACTED]@example.invalid"]),
        ("at_slash_bare_raw_dotless", _join(s, "@db/path"), [s], ["[REDACTED]@[REDACTED]/path"]),
        (
            "cli_u_spaced_colon",
            _join("curl ", "-u ", "alice: ", s, " https://example.invalid"),
            [s, "alice"],
            ["-u [REDACTED] https://example.invalid"],
        ),
        ("cli_u_spaced_both", _join("curl ", "-u ", "alice : ", s), [s, "alice"], ["-u [REDACTED]"]),
        ("cli_u_spaced_quoted", _join("curl ", "-u ", "alice: ", '"', s, '"'), [s, "alice"], ["-u [REDACTED]"]),
        (
            "cli_u_spaced_unclosed",
            _join("curl ", "-u ", "alice: ", '"', s, "\nnext"),
            [s, "alice"],
            ["-u [REDACTED]\nnext"],
        ),
        ("cli_u_spaced_tool_colon", _join("tool ", "-u ", "alice: ", s), [s, "alice"], ["-u [REDACTED]"]),
        (
            "cli_u_prefixed_cmd",
            _join("sudo ", "curl ", "-u ", s, " https://example.invalid"),
            [s],
            ["sudo curl -u [REDACTED]"],
        ),
        ("cli_u_unclosed_quote", _join("curl ", "-u ", '"', s), [s], ['"[REDACTED]']),
        ("cli_long_unclosed_quote", _join("tool --", "pass", "word=", '"', s), [s], ['"[REDACTED]']),
        (
            "cli_u_empty_pw_url",
            _join("curl ", "-u ", "alice: ", "https://example.invalid"),
            ["alice"],
            ["-u [REDACTED]: https://example.invalid"],
        ),
        ("colon_dbl_open_yaml", _join("tok", "en: ", '"', s), [s], ['"[REDACTED]']),
        ("colon_dbl_open_json", _join('"', "tok", 'en": ', '"', s), [s], ['"[REDACTED]']),
        ("colon_dbl_open_esc_json", _join('\\"', "tok", 'en\\":\\"', s), [s], ['\\"[REDACTED]']),
        ("colon_dbl_open_esc_nl", _join("tok", "en: ", '"', s, "\\r\\nnext"), [s], ['"[REDACTED]\\r\\nnext']),
        ("eq_dbl_open_env", _join("API_", "TOK", "EN=", '"', s), [s], ['"[REDACTED]']),
        ("trail_cli_colon", _join("curl ", "-u ", "u1:p1", ": next"), ["p1"], ["-u [REDACTED]: next"]),
        ("trail_cli_pipe", _join("curl ", "-u ", "u1:p1", "|next"), ["p1"], ["-u [REDACTED]|next"]),
    ]

    for name, raw, forbidden, required in cases:
        once = sv._sanitize_diag(raw)
        twice = sv._sanitize_diag(once)
        for bad in forbidden:
            assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
        for req in required:
            assert req in once, f"{name}: missing {req!r} in {once!r}"
        assert "\r" not in once, f"{name}: CR remained in {once!r}"
        assert twice == once, f"{name}: not idempotent ({once!r} != {twice!r})"

    benign_extra = [
        _join("key=", "MIIE", "B" * 75),  # 79 non-IBA chars
        "//=[REDACTED] tailKeep",
        "//=[REDACTED] next",
        "sha256 digest mismatch",
        "https://[REDACTED] HTTP/1.1",
        "https://[REDACTED] https://example.invalid",
        "next=//example.invalid/path",
        "https://[REDACTED] returned 403",
        "TOKEN_TTL=3600 max_tokens=100",
    ]
    for sample in benign_extra:
        assert sv._sanitize_diag(sample) == sample, f"over-redacted benign sample: {sample!r}"


def test_sanitizer_timing_linear_at_50k() -> None:
    payloads = {
        "brackets": "[" * 50000,
        "redacted_rep": "[REDACTED]" * 5000,
        "brackets_word": "[" * 25000 + "REDACTED" + "[" * 25000,
        "at_rep": "a@b@" * 12500,
        "pct40_rep": "a%40" * 12500,
        "pct2540_rep": "a%2540" * 8333,
        "pct_mixed_rep": "a@b%40c%2540" * 4166,
        "pct_mixed_50k": "https://" + "%252f%2540" * 5000 + "example.com",
        "enc2_https_rep_2630": "https://%253a%2540" * 2630,
        "https_ats_sp_50k": "https://" + "@ " * 25000,
        "colon_dbl_open_50k": 'token: "' * 6250,
        "colon_dbl_uncl_50k": 'token: "' + "a" * 50000,
        "eq_dbl_open_50k": 'TOKEN="' * 7142,
        "red_sp_at_50k": " " * 25000 + "@ " * 12500,
        "red_rep_50k": "https://=[REDACTED] " * 2500,
        "key_rep_50k": "key=" * 12500,
        "digest_rep_50k": 'Digest username="a", ' * 2380,
        "scheme_rep": "https://" * 6250,
        "escaped_quotes": ('\\"' + '\\\\\\"') * 8000,
        "cli_u_rep": _join("curl ", "-u ", "a ") * 5000,
        "ansi_csi": "\x1b[" + "1;" * 24998 + "m",
        "ansi_osc_unterm": "\x1b]0;" + "x" * 49996,
        "plain_mixed": "rc=0 path=/usr/bin/sshd ok:true " * 1600,
    }
    for name, text in payloads.items():
        t0 = time.perf_counter()
        out = sv._sanitize_diag(text)
        dt = time.perf_counter() - t0
        if dt >= 0.30:
            # Retry under parallel CPU load so a transient stall does not flake.
            trials = [dt]
            for _ in range(2):
                t0 = time.perf_counter()
                sv._sanitize_diag(text)
                trials.append(time.perf_counter() - t0)
            dt = sorted(trials)[1]
        assert dt < 0.30, f"{name}: took {dt:.4f}s (>=0.30s) on len={len(text)}"
        assert sv._sanitize_diag(out) == out, f"{name}: not idempotent"

    def _best_of_3(sample: str) -> float:
        best = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            sv._sanitize_diag(sample)
            elapsed = time.perf_counter() - t0
            if elapsed < best:
                best = elapsed
        return best

    scaling_cases = (
        (
            "pct_mixed",
            "https://" + "%252f%2540" * 1000 + "example.com",
            "https://" + "%252f%2540" * 4000 + "example.com",
        ),
        ("enc2_https_rep", "https://%253a%2540" * 400, "https://%253a%2540" * 1600),
    )
    for name, small, large in scaling_cases:
        t_small = _best_of_3(small)
        t_large = _best_of_3(large)
        limit = max(t_small * 8.0, 0.08)
        assert t_large < limit, f"{name}: 4x scaling {t_small:.4f}s -> {t_large:.4f}s (limit {limit:.4f}s)"
