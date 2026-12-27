"""Hardening tests for stayturgid.android_common.native_agent_config."""

from __future__ import annotations

import errno
import importlib.util
import json
import os
import stat
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = (
    REPO_ROOT
    / "ansible_collections"
    / "stayturgid"
    / "android_common"
    / "plugins"
    / "modules"
    / "native_agent_config.py"
)
SPEC = importlib.util.spec_from_file_location("native_agent_config_hardening", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _BoolLikeInt(int):
    pass


def _run_module(mocker, args, command_fn):
    """Drive mod.main() with mocked AnsibleModule I/O."""
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    captured = {}

    def fake_run_command(self, cmd, *a, **kw):
        return command_fn(cmd)

    def fake_exit(self, **kw):
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return captured


def _make_fake_module(tmpdir: str, run_command_fn=None):
    failures = []

    def fail_json(**kw):
        failures.append(kw)
        raise SystemExit(1)

    def get_bin_path(name, required=False):
        return None

    return SimpleNamespace(
        tmpdir=tmpdir,
        run_command=run_command_fn or (lambda cmd, *a, **kw: (0, "", "")),
        fail_json=fail_json,
        get_bin_path=get_bin_path,
        _failures=failures,
    )


# ---------------------------------------------------------------------------
# Strict iterative JSON pre-parse
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "[]",
        "123",
        '"str"',
        "true",
        "null",
        "not json",
        '{"targets":',
        "{} {}",
        "{} trailing",
        '{"a": 1,}',
        '{"a": [1,]}',
        '{"a": 01}',
        '{"a": -01}',
        '{"a": 1.}',
        '{"a": 1e}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e309}',
        '{"a": 1e+309}',
        '{"a": 1e999}',
        '{"a": -1e999}',
        '{"a": 1.8e308}',
        '{"a": 1e999999999}',
        '{"a": 1e-1000}',
        '{"a": ' + "9" * 65 + "}",
        '{"a": 0.' + "1" * 65 + "}",
        '{"a": "\\x41"}',
        '{"a": "b\nc"}',
        '{"a": "b\tc"}',
        '{"a": "\ud800"}',
        '{"a": "\\uD800"}',
        '{"a": "\\uDC00"}',
        '{"a": "\\uD800\\u0041"}',
        '{"a": "\\uD800\\uD800"}',
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        '{"targets": [], "t\\u0061rgets": []}',
        '{"\\uD83D\\uDE00": 1, "\U0001f600": 2}',
        '{"a":' * 17 + "{}" + "}" * 17,
        '{"a":[' + ",".join(["0"] * 4100) + "]}",
        '{"a":"' + "x" * (256 * 1024) + '"}',
    ],
)
def test_parse_config_rejects_adversarial_json(raw):
    assert mod.parse_config(raw) is None


@pytest.mark.parametrize("bad_input", [None, b"{}", 123, ["a"], {"a": 1}, _StrSub("{}")])
def test_parse_config_rejects_non_exact_str(bad_input):
    assert mod.parse_config(bad_input) is None


def test_parse_config_accepts_valid_objects():
    assert mod.parse_config("{}") == {}
    assert mod.parse_config('{"n": -0, "ok": true, "nil": null, "emoji": "\\uD83D\\uDE00"}') == {
        "n": 0,
        "ok": True,
        "nil": None,
        "emoji": "\U0001f600",
    }
    assert mod.parse_config('{"small": 1e-309}') == {"small": 1e-309}
    cfg = {"shizuku_pkg": "moe.shizuku.privileged.api", "targets": ["100.0.0.3:5555"]}
    assert mod.parse_config(json.dumps(cfg, indent=2)) == cfg


# ---------------------------------------------------------------------------
# Strict input validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "device",
    [
        "",
        " dev",
        "dev ",
        "-s",
        "--help",
        "dev;id",
        "dev|id",
        "dev&id",
        "dev$(id)",
        "dev`id`",
        "dev/sub",
        "dev\\sub",
        "a..b",
        "dev\x00x",
        "dev\tx",
        "dev\nx",
        "dev\rx",
        "dev\x1b[31m",
        "dev\x85x",
        "dev\u200bx",
        "dev\ud800x",
        "dev\u2028x",
        "dev\u2029x",
        "[notipv6]:5555",
        "[::1]:0",
        "[::1]:70000",
        "adb-123 (0)._adb-tls-connect._tcp",
        "adb-123 (2)",
        "adb-123 (2);id._adb-tls-connect._tcp",
        "-adb-123 (2)._adb-tls-connect._tcp",
        "adb..123 (2)._adb-tls-connect._tcp",
        "adb-123 (2)._adb-tls-other._tcp",
        "a" * 256,
        _StrSub("dev"),
    ],
)
def test_validate_device_rejects_unsafe_inputs(device):
    with pytest.raises(ValueError):
        mod._validate_device(device)


@pytest.mark.parametrize(
    "device",
    [
        "dev",
        "GN43T503430603PS",
        "100.124.55.39:5555",
        "[::1]:5555",
        "adb-1234-abc._adb-tls-connect._tcp",
        "Pixel 7a._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-pairing._tcp.",
        "Pixel 7a (12)._adb-tls-connect._tcp",
    ],
)
def test_validate_device_accepts_valid_inputs(device):
    assert mod._validate_device(device) == device


@pytest.mark.parametrize(
    "pkg",
    [
        "",
        "org",
        "-org.example",
        "org..example",
        "org/example",
        "org.example;id",
        "org.example\t",
        "org.example\n",
        "org.example\r",
        "org.example\x00",
        "org.example\u202e",
        "org.example.1bad",
        "org.example.",
        "org.example ",
        _StrSub("org.stayturgid.agent"),
    ],
)
def test_validate_package_rejects_unsafe_inputs(pkg):
    with pytest.raises(ValueError):
        mod.external_config_path(pkg)


@pytest.mark.parametrize(
    "target",
    [
        "",
        "-host:5555",
        ":5555",
        "100.0.0.3:0",
        "100.0.0.3:65536",
        "100.0.0.3:05555",
        "100.0.0.3:5555;id",
        "100.0.0.3:5555\t",
        "100.0.0.3:5555\n",
        "100.0.0.3:5555\r",
        "100.0.0.3:5555 ",
        "host/path:5555",
        "a..b:5555",
        "bad host:5555",
        "[::1]:99999",
        "100.0.0.3:5555:extra",
    ],
)
def test_validate_target_rejects_unsafe_inputs(target):
    with pytest.raises(ValueError):
        mod.desired_config([target], "moe.shizuku.privileged.api")


def test_desired_config_accepts_valid_targets_and_tuple():
    out = mod.desired_config(("100.0.0.3:5555", "hd8.tailnet.ts.net", "[::1]:5555"), "moe.shizuku.privileged.api")
    assert out == {
        "shizuku_pkg": "moe.shizuku.privileged.api",
        "targets": ["100.0.0.3:5555", "hd8.tailnet.ts.net", "[::1]:5555"],
    }
    with pytest.raises(ValueError):
        mod.desired_config("100.0.0.3:5555", "moe.shizuku.privileged.api")
    with pytest.raises(ValueError):
        mod.desired_config(["100.0.0.3:5555"] * 257, "moe.shizuku.privileged.api")


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, 3601, float("nan"), float("inf"), float("-inf"), 1e9, 10**400, "180", _BoolLikeInt(10)],
)
def test_validate_timeout_rejects_invalid_values(bad_timeout):
    with pytest.raises(ValueError):
        mod._validate_timeout(bad_timeout)


def test_validate_timeout_accepts_bounded_numbers():
    assert mod._validate_timeout(180) == 180
    assert mod._validate_timeout(0.5) == 0.5


# ---------------------------------------------------------------------------
# Safe temporary staging I/O
# ---------------------------------------------------------------------------


def test_validate_tmpdir_accepts_dots_in_segment_and_rejects_traversal_or_symlink(tmp_path):
    dotted = tmp_path / "a..b"
    dotted.mkdir()
    assert mod._validate_tmpdir(str(dotted)) == str(dotted)

    link = tmp_path / "sym"
    link.symlink_to(dotted)
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(link))

    reg = tmp_path / "file"
    reg.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(reg))

    with pytest.raises(ValueError):
        mod._validate_tmpdir("relative/dir")
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(tmp_path / "a" / ".." / "b"))
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(dotted) + "\n")


def test_write_temp_config_mode_fsync_and_utf8_bounds(tmp_path):
    path = mod._write_temp_config(str(tmp_path), '{"targets": []}\n')
    try:
        st = os.lstat(path)
        assert stat.S_ISREG(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o600
        assert Path(path).read_text(encoding="utf-8") == '{"targets": []}\n'
    finally:
        os.unlink(path)

    with pytest.raises(ValueError):
        mod._write_temp_config(str(tmp_path), "\ud800")
    with pytest.raises(ValueError):
        mod._write_temp_config(str(tmp_path), "x" * (256 * 1024 + 1))
    with pytest.raises(ValueError):
        mod._write_temp_config(str(tmp_path), b"{}")


def test_fsync_ignores_only_supported_errnos(monkeypatch):
    for code in (errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
        monkeypatch.setattr(os, "fsync", lambda _fd, c=code: (_ for _ in ()).throw(OSError(c, "ignored")))
        mod._fsync_ignore_unsupported(3)

    monkeypatch.setattr(os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError(errno.EIO, "boom")))
    with pytest.raises(OSError) as excinfo:
        mod._fsync_ignore_unsupported(3)
    assert excinfo.value.errno == errno.EIO


def test_install_config_rejects_non_str_without_creating_temp_file(tmp_path):
    fake = _make_fake_module(str(tmp_path))
    with pytest.raises(SystemExit):
        mod.install_config(fake, "dev", "org.stayturgid.agent", 123)
    assert list(tmp_path.iterdir()) == []
    assert fake._failures and "local staging failed" in fake._failures[0]["msg"]


def test_install_config_cleans_up_temp_file_on_push_exception(tmp_path):
    def boom(_cmd):
        raise RuntimeError("push crashed")

    fake = _make_fake_module(str(tmp_path), run_command_fn=boom)
    with pytest.raises(RuntimeError, match="push crashed"):
        mod.install_config(fake, "dev", "org.stayturgid.agent", "{}\n")
    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------------------
# Module integration: quoting, atomic remote install, sanitized diagnostics
# ---------------------------------------------------------------------------


def test_main_installs_atomically_with_quoted_commands_and_sanitizes_errors(mocker):
    seen_cmds = []
    secret = _join("gh", "p_", "Z" * 28)
    cat_count = 0

    def command(cmd):
        nonlocal cat_count
        seen_cmds.append(cmd)
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            return (0, "package:org.stayturgid.agent\n", "")
        if "cat -- " in joined:
            cat_count += 1
            if cat_count == 1:
                return (1, "", "missing")
            return (0, json.dumps({"shizuku_pkg": "moe.shizuku.privileged.api", "targets": ["100.0.0.3:5555"]}), "")
        return (0, "", "")

    res = _run_module(mocker, {"device": "dev", "targets": ["100.0.0.3:5555"], "connect": False}, command)
    assert res == {
        "changed": True,
        "failed": False,
        "path": "/sdcard/Android/data/org.stayturgid.agent/files/peer.json",
    }
    shell_cmds = [c[-1] for c in seen_cmds if "shell" in c]
    install_cmd = next(c for c in shell_cmds if "mv -f -- " in c)
    assert "mkdir -p -- " in install_cmd
    assert "cp -- " in install_cmd
    assert "rm -f -- " in install_cmd
    assert "exit $rc" in install_cmd

    def fail_stage(cmd):
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            return (0, "package:org.stayturgid.agent\n", "")
        if "cat -- " in joined:
            return (1, "", "missing")
        if " push " in f" {joined} ":
            return (1, "", _join("\x1b[31mAuth", "orization: Bea", "rer ", secret, "\x1b[0m"))
        return (0, "", "")

    err_res = _run_module(mocker, {"device": "dev", "targets": ["100.0.0.3:5555"], "connect": False}, fail_stage)
    assert err_res["failed"] is True
    assert secret not in err_res["msg"]
    assert "\x1b" not in err_res["msg"]
    assert "[REDACTED]" in err_res["msg"]


def test_main_rejects_bad_device_before_calling_run_command(mocker):
    called = []
    res = _run_module(
        mocker,
        {"device": "-bad;id", "targets": [], "connect": False},
        lambda cmd: called.append(cmd) or (0, "", ""),
    )
    assert res["failed"] is True
    assert "invalid parameter" in res["msg"]
    assert called == []


# ---------------------------------------------------------------------------
# Diagnostic sanitizer: delegation to the shared collection ``diag_redact``.
# Engine correctness/timing is covered by the shared module's own tests.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "benign",
    [
        "git@github.com:org/repo.git",
        "https://example.com/api/v1/items?page=2&sort=asc",
        "https://example.com/@alice",
        "https://example.com:8080/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0 shell id",
        "status: [REDACTED]",
        "file:///var/tmp/doc.txt",
        "192.168.1.5:5555",
        "adb-SERIAL123-aBcDeF._adb-tls-connect._tcp (2)",
    ],
)
def test_sanitizer_preserves_benign_strings(benign):
    out = mod._sanitize_diagnostic(benign)
    assert out == benign
    assert mod._sanitize_diagnostic(out) == out


def test_sanitizer_delegates_to_shared_diag_redact(monkeypatch):
    calls = []

    def spy(value, **kwargs):
        calls.append((value, kwargs))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    assert mod._sanitize_diagnostic("x", max_len=7) == "delegated"
    assert mod._sanitize_diagnostic("y") == "delegated"
    assert calls == [("x", {"max_len": 7, "single_line": True}), ("y", {"max_len": None, "single_line": True})]


def test_sanitizer_shared_engine_smoke_redacts_and_scrubs_controls():
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    tok_gh = _join("gh", "p_", "A" * 28)
    pw = _join("s3cr", "3tP", "ass99")
    out = mod._sanitize_diagnostic(
        _join("\x1b[31mAuth", "orization: Bea", "rer ", pw, "\x1b[0m token=", tok_gh, " ok"),
        max_len=mod._MAX_DIAGNOSTIC_LEN,
    )
    assert pw not in out
    assert tok_gh not in out
    assert "\x1b" not in out
    assert "[REDACTED]" in out
    assert mod._sanitize_diagnostic(out, max_len=mod._MAX_DIAGNOSTIC_LEN) == out


def test_sanitizer_handles_none_bytes_and_bounds():
    assert mod._sanitize_diagnostic(None) == ""
    assert mod._sanitize_diagnostic(b"plain \xff text") == "plain \ufffd text"
    out = mod._sanitize_diagnostic("a" * 10_000, max_len=64)
    assert len(out) <= 64


def test_sanitizer_is_linear_time_on_adversarial_inputs():
    unit = "a:b@"
    probes = {
        "auth_100k": "Authorization: " + "a" * 100_000,
        "colon_at_50k": unit * 12_500,
        "redacted_50k": "[REDACTED]" * 5_000,
        "ansi_50k": "\x1b[31m" * 10_000,
        "cli_u_50k": "curl -u a:b " * 4_000,
        "bare_at_50k": "a@" * 25_000,
    }
    for name, payload in probes.items():
        t0 = time.perf_counter()
        mod._sanitize_diagnostic(payload, max_len=mod._MAX_DIAGNOSTIC_LEN)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.0, f"{name} took {elapsed:.3f}s"
