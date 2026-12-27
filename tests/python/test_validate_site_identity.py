"""Unit tests for control/bin/validate_site_identity.py drift helpers."""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_LIB = _ROOT / "control" / "lib"
if str(_LIB) not in sys.path:
    sys.path.insert(0, str(_LIB))


def _load_validator():
    path = _ROOT / "control" / "bin" / "validate_site_identity.py"
    spec = importlib.util.spec_from_file_location("validate_site_identity", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    mod.__file__ = str(path)
    spec.loader.exec_module(mod)
    return mod


v = _load_validator()


@dataclass(frozen=True)
class _Dev:
    alias: str
    ansible_host: str
    device_usb_serial: str
    device_lan_ip: str
    device_phone_number: str = "-"
    device_label: str = "label"
    ansible_port: int = 8022
    ansible_user: str = "termux"
    stayturgid_automation_mode: str = "native"


@dataclass(frozen=True)
class _Ctrl:
    ssh_user: str = "operator"
    lan_ip: str = "192.0.2.1"
    tailscale_ip: str = "100.0.0.1"


@dataclass(frozen=True)
class _Site:
    telegram_allowed_users: tuple[str, ...]
    telegram_home_channel: str
    devices: dict
    control_node: _Ctrl


def test_is_generic_fixture_aliases_and_rfc5737() -> None:
    assert v.is_generic_fixture("oneui-device")
    assert v.is_generic_fixture("stock-android-device")
    assert v.is_generic_fixture("fireos-device")
    assert v.is_generic_fixture("192.0.2.11")
    assert v.is_generic_fixture("100.0.0.11")
    assert v.is_generic_fixture("EXAMPLE-SERIAL-ONEUI")
    assert not v.is_generic_fixture("prod-phone")
    assert not v.is_generic_fixture("198.18.0.1")  # not TEST-NET


def test_build_drift_patterns_skips_generic_identity() -> None:
    site = _Site(
        telegram_allowed_users=(),
        telegram_home_channel="",
        devices={
            "oneui-device": _Dev(
                "oneui-device",
                "100.0.0.11",
                "EXAMPLE-SERIAL-ONEUI",
                "192.0.2.11",
                "+15550100011",
            )
        },
        control_node=_Ctrl(),
    )
    patterns = v._build_drift_patterns(site)
    assert patterns == []


def test_build_drift_patterns_includes_production_identity() -> None:
    site = _Site(
        telegram_allowed_users=(),
        telegram_home_channel="",
        devices={
            "prod-phone": _Dev(
                "prod-phone",
                "198.18.0.50",
                "REALSERIAL001",
                "10.0.0.50",
                "+14155551234",
            )
        },
        control_node=_Ctrl(lan_ip="10.0.0.1", tailscale_ip="198.18.0.1"),
    )
    patterns = v._build_drift_patterns(site)
    descs = [d for _, d in patterns]
    assert any("device alias 'prod-phone'" in d for d in descs)
    assert any("ansible_host IP" in d for d in descs)
    assert any("USB serial" in d for d in descs)
    assert any("LAN IP" in d for d in descs)
    assert any("phone number" in d for d in descs)
    assert any("control node LAN IP" in d for d in descs)
    assert any("control node Tailscale IP" in d for d in descs)


def test_check_drift_finds_hardcoded_alias(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _Site(
        telegram_allowed_users=(),
        telegram_home_channel="",
        devices={
            "prod-phone": _Dev(
                "prod-phone",
                "198.18.0.50",
                "REALSERIAL001",
                "10.0.0.50",
                "+14155551234",
            )
        },
        control_node=_Ctrl(lan_ip="10.0.0.1", tailscale_ip="198.18.0.1"),
    )
    src = tmp_path / "tool.py"
    src.write_text('HOST = "prod-phone"\n', encoding="utf-8")
    # Pretend tmp_path is a git repo root with one tracked file
    monkeypatch.setattr(
        "subprocess.run",
        lambda *_a, **_kw: type(
            "R",
            (),
            {"returncode": 0, "stdout": "tool.py\n", "stderr": ""},
        )(),
    )
    # Make Path.suffix check work: root is tmp_path
    violations = v.check_drift(site, tmp_path)
    assert len(violations) == 1
    assert violations[0]["file"] == "tool.py"
    assert "prod-phone" in violations[0]["pattern"]


def test_check_drift_clean_when_no_matches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = _Site(
        telegram_allowed_users=(),
        telegram_home_channel="",
        devices={
            "prod-phone": _Dev(
                "prod-phone",
                "198.18.0.50",
                "REALSERIAL001",
                "10.0.0.50",
                "+14155551234",
            )
        },
        control_node=_Ctrl(lan_ip="10.0.0.1", tailscale_ip="198.18.0.1"),
    )
    src = tmp_path / "tool.py"
    src.write_text('HOST = "oneui-device"\n', encoding="utf-8")
    monkeypatch.setattr(
        "subprocess.run",
        lambda *_a, **_kw: type(
            "R",
            (),
            {"returncode": 0, "stdout": "tool.py\n", "stderr": ""},
        )(),
    )
    assert v.check_drift(site, tmp_path) == []


# ---------------------------------------------------------------------------
# B6: .cf scanning + site-overlay denylist patterns (Gemini #3, H1 scanner gap)
# ---------------------------------------------------------------------------


def _prod_site() -> "_Site":
    return _Site(
        telegram_allowed_users=(),
        telegram_home_channel="",
        devices={
            "prod-phone": _Dev(
                "prod-phone",
                "198.18.0.50",
                "REALSERIAL001",
                "10.0.0.50",
                "+14155551234",
            )
        },
        control_node=_Ctrl(lan_ip="10.0.0.1", tailscale_ip="198.18.0.1"),
    )


def _fake_tracked(monkeypatch: pytest.MonkeyPatch, names: str) -> None:
    monkeypatch.setattr(
        "subprocess.run",
        lambda *_a, **_kw: type("R", (), {"returncode": 0, "stdout": names, "stderr": ""})(),
    )


def test_check_drift_scans_cf_policy_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """H1 scanner gap: a live address rendered into a tracked .cf must fail."""
    leak = tmp_path / "cf-runagent.cf"
    leak.write_text('hosts => { "198.18.0.50:5308" };\n', encoding="utf-8")
    _fake_tracked(monkeypatch, "cf-runagent.cf\n")
    violations = v.check_drift(_prod_site(), tmp_path)
    assert len(violations) == 1
    assert violations[0]["file"] == "cf-runagent.cf"


def test_check_drift_applies_overlay_denylist_patterns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A denylisted-subnet literal not in the live inventory must still fail."""
    src = tmp_path / "tool.py"
    src.write_text('FALLBACK = "10.99.1.7"\n', encoding="utf-8")
    _fake_tracked(monkeypatch, "tool.py\n")
    extra = [(r"\b10\.99\.\d{1,3}\.\d{1,3}\b", "site denylist pattern 'lan'")]
    violations = v.check_drift(_prod_site(), tmp_path, extra)
    assert len(violations) == 1
    assert "site denylist" in violations[0]["pattern"]
    # Without the overlay the same literal passes (it is not live inventory).
    assert v.check_drift(_prod_site(), tmp_path) == []


def test_parse_identity_patterns_flat_yaml() -> None:
    text = "---\n# comment\npatterns:\n  - '\\b192\\.0\\.2\\.\\d{1,3}\\b'\n  - '\\bexample\\b'\n"
    assert v._parse_identity_patterns(text) == [
        "\\b192\\.0\\.2\\.\\d{1,3}\\b",
        "\\bexample\\b",
    ]


def test_load_overlay_patterns_from_active_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = tmp_path / "site-overlay"
    (site / "inventory").mkdir(parents=True)
    (site / "ansible.cfg").write_text("[defaults]\ninventory = inventory/hosts.yml\n", encoding="utf-8")
    (site / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")
    (site / "registry").mkdir()
    (site / "registry" / "identity-patterns.yml").write_text(
        "patterns:\n  - '\\b10\\.99\\.\\d{1,3}\\.\\d{1,3}\\b'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ANSIBLE_CONFIG", str(site / "ansible.cfg"))
    pairs = v.load_overlay_patterns(_ROOT)
    assert len(pairs) == 1
    assert pairs[0][0] == "\\b10\\.99\\.\\d{1,3}\\.\\d{1,3}\\b"


def test_load_overlay_patterns_absent_without_overlay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    upstream = tmp_path / "product-ansible"
    upstream.mkdir()
    (upstream / "ansible.cfg").write_text("[defaults]\ninventory = hosts.yml\n", encoding="utf-8")
    (upstream / "hosts.yml").write_text("all: {}\n", encoding="utf-8")
    monkeypatch.setenv("ANSIBLE_CONFIG", str(upstream / "ansible.cfg"))
    assert v.load_overlay_patterns(_ROOT) == []


def test_load_overlay_patterns_invalid_regex_is_fatal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = tmp_path / "site-overlay"
    (site / "registry").mkdir(parents=True)
    (site / "ansible.cfg").write_text("[defaults]\ninventory = hosts.yml\n", encoding="utf-8")
    (site / "hosts.yml").write_text("all: {}\n", encoding="utf-8")
    (site / "registry" / "identity-patterns.yml").write_text("patterns:\n  - '(unbalanced'\n", encoding="utf-8")
    monkeypatch.setenv("ANSIBLE_CONFIG", str(site / "ansible.cfg"))
    with pytest.raises(ValueError, match="Invalid regex"):
        v.load_overlay_patterns(_ROOT)


def test_load_overlay_patterns_explicit_tendcf_selector_error_is_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tendcf_ops = tmp_path / "tendcf-ops"
    tendcf_ops.mkdir()
    monkeypatch.delenv("ANSIBLE_CONFIG", raising=False)
    monkeypatch.delenv("STAYTURGID_SITE_DIR", raising=False)
    monkeypatch.setenv("TENDCF_OPS_ROOT", str(tendcf_ops))
    monkeypatch.setenv("TENDCF_SITE", "missing")
    with pytest.raises(ValueError, match="Explicit site selector failed"):
        v.load_overlay_patterns(_ROOT)


# ---------------------------------------------------------------------------
# Hardening guards: bounded I/O, overlay patterns, drift, secrets, CLI
# ---------------------------------------------------------------------------


def _write_overlay_cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    site = tmp_path / "site-overlay"
    reg = site / "registry"
    reg.mkdir(parents=True)
    (site / "ansible.cfg").write_text("[defaults]\ninventory = hosts.yml\n", encoding="utf-8")
    (site / "hosts.yml").write_text("all: {}\n", encoding="utf-8")
    monkeypatch.setenv("ANSIBLE_CONFIG", str(site / "ansible.cfg"))
    return reg / "identity-patterns.yml"


def test_read_regular_text_bounds_and_file_types(tmp_path: Path) -> None:
    import os

    regular = tmp_path / "ok.txt"
    regular.write_text("hello", encoding="utf-8")
    assert v._read_regular_text(regular, max_bytes=5) == "hello"

    with pytest.raises(ValueError, match="non-negative"):
        v._read_regular_text(regular, max_bytes=-1)

    with pytest.raises(ValueError, match="byte limit"):
        v._read_regular_text(regular, max_bytes=4)

    link = tmp_path / "link.txt"
    link.symlink_to(regular)
    with pytest.raises(OSError, match="symlink"):
        v._read_regular_text(link)

    with pytest.raises(OSError, match="Not a regular file"):
        v._read_regular_text(tmp_path)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.txt"
        os.mkfifo(fifo)
        with pytest.raises(OSError, match="Not a regular file"):
            v._read_regular_text(fifo)


def test_sanitize_text_strips_ansi_and_unsafe_unicode_only() -> None:
    raw = "host=\x1b[31m198.18.0.50\x1b[0m \x9b1mexample.org\x9b0m\x00\u202e\ud800\u2028\u2029"
    assert v._sanitize_text(raw) == "host=198.18.0.50 example.org"


def test_load_overlay_patterns_refuses_symlink_and_non_regular(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    patterns_file = _write_overlay_cfg(tmp_path, monkeypatch)
    target = tmp_path / "outside.yml"
    target.write_text("patterns:\n  - 'prod'\n", encoding="utf-8")
    patterns_file.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        v.load_overlay_patterns(_ROOT)

    patterns_file.unlink()
    patterns_file.mkdir()
    with pytest.raises(ValueError, match="non-regular"):
        v.load_overlay_patterns(_ROOT)

    if hasattr(os, "mkfifo"):
        patterns_file.rmdir()
        os.mkfifo(patterns_file)
        with pytest.raises(ValueError, match="non-regular"):
            v.load_overlay_patterns(_ROOT)


def test_load_overlay_patterns_enforces_count_length_and_chars(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    patterns_file = _write_overlay_cfg(tmp_path, monkeypatch)

    many = "patterns:\n" + "".join(f"  - 'p{i}'\n" for i in range(501))
    patterns_file.write_text(many, encoding="utf-8")
    with pytest.raises(ValueError, match="Too many overlay patterns"):
        v.load_overlay_patterns(_ROOT)

    too_long = "patterns:\n  - '" + ("a" * 513) + "'\n"
    patterns_file.write_text(too_long, encoding="utf-8")
    with pytest.raises(ValueError, match="512"):
        v.load_overlay_patterns(_ROOT)

    for bad in ("a\x00b", "a\x1b[31mb", "a\u202eb", "a\u2028b", "a\u2029b", "a\rb"):
        patterns_file.write_text(f"patterns:\n  - '{bad}'\n", encoding="utf-8")
        with pytest.raises(ValueError, match="disallowed control/format"):
            v.load_overlay_patterns(_ROOT)

    patterns_file.write_bytes(b"patterns:\n  - 'a\xed\xa0\x80b'\n")
    with pytest.raises(ValueError, match="Cannot read|disallowed control/format"):
        v.load_overlay_patterns(_ROOT)


def test_check_drift_subprocess_kwargs_and_fallback_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    leak = tmp_path / "app.py"
    leak.write_text('HOST = "prod-phone"\n', encoding="utf-8")
    seen: list[tuple[tuple, dict]] = []

    def _capture(*args, **kwargs):
        seen.append((args, kwargs))
        return type("R", (), {"returncode": 0, "stdout": "app.py\n", "stderr": ""})()

    monkeypatch.setattr("subprocess.run", _capture)
    assert len(v.check_drift(_prod_site(), tmp_path)) == 1
    assert seen[0][0][0] == ["git", "ls-files"]
    assert seen[0][1]["stdin"] is subprocess.DEVNULL
    assert seen[0][1]["timeout"] == 30.0
    assert seen[0][1]["encoding"] == "utf-8"
    assert seen[0][1]["errors"] == "replace"

    for exc in (
        subprocess.TimeoutExpired(["git", "ls-files"], 30.0),
        OSError("missing git"),
        ValueError("bad fd"),
    ):

        def _fail(*_a, _exc=exc, **_kw):
            raise _exc

        monkeypatch.setattr("subprocess.run", _fail)
        assert len(v.check_drift(_prod_site(), tmp_path)) == 1

    monkeypatch.setattr(
        "subprocess.run",
        lambda *_a, **_kw: type("R", (), {"returncode": False, "stdout": "", "stderr": ""})(),
    )
    assert len(v.check_drift(_prod_site(), tmp_path)) == 1


def test_check_drift_blocks_traversal_symlinks_and_oversized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text('HOST = "prod-phone"\n', encoding="utf-8")
    ext_dir = tmp_path / "ext"
    ext_dir.mkdir()
    (ext_dir / "nested.py").write_text('HOST = "prod-phone"\n', encoding="utf-8")

    (repo / "link.py").symlink_to(outside)
    (repo / "ext_link").symlink_to(ext_dir)
    (repo / "loop_dir").symlink_to(repo)
    (repo / "big.py").write_text('HOST = "prod-phone"\n' + ("x" * (4 * 1024 * 1024 + 16)), encoding="utf-8")

    _fake_tracked(
        monkeypatch,
        "\n".join(
            [
                "../outside.py",
                str(outside),
                "sub\\..\\outside.py",
                "link.py",
                "ext_link/nested.py",
                "bad\x00name.py",
                "big.py",
            ]
        )
        + "\n",
    )
    assert v.check_drift(_prod_site(), repo) == []

    monkeypatch.setattr(
        "subprocess.run",
        lambda *_a, **_kw: type("R", (), {"returncode": 1, "stdout": "", "stderr": ""})(),
    )
    assert v.check_drift(_prod_site(), repo) == []


def test_check_drift_direct_invalid_regex_and_sanitizes_excerpt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="Invalid drift pattern"):
        v.check_drift(_prod_site(), tmp_path, [("(unbalanced", "bad")])

    src = tmp_path / "tool.py"
    src.write_text('URL = "\x1b[31mhttps://198.18.0.50/api\x1b[0m\u202e\x00"\n', encoding="utf-8")
    _fake_tracked(monkeypatch, "tool.py\n")
    violations = v.check_drift(_prod_site(), tmp_path)
    assert len(violations) == 1
    assert violations[0]["excerpt"] == 'URL = "https://198.18.0.50/api"'


def test_check_secrets_refuses_unsafe_paths_and_sanitizes_output(tmp_path: Path) -> None:
    import os

    token = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk"
    inv_dir = tmp_path / "inv"
    inv_dir.mkdir()
    outside = tmp_path / "outside.yml"
    outside.write_text(f"token: {token}\n", encoding="utf-8")

    link = tmp_path / "link.yml"
    link.symlink_to(outside)
    link_findings = v.check_secrets(link)
    assert len(link_findings) == 1
    assert "symlink" in link_findings[0]["excerpt"]

    big = inv_dir / "big.yml"
    big.write_text("a: " + ("x" * (4 * 1024 * 1024 + 16)), encoding="utf-8")
    (inv_dir / "link_in_dir.yml").symlink_to(outside)
    (inv_dir / "loop").symlink_to(inv_dir)
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "inv.fifo"
        os.mkfifo(fifo)
        fifo_findings = v.check_secrets(fifo)
        assert len(fifo_findings) == 1
        assert "non-regular" in fifo_findings[0]["excerpt"]
        os.mkfifo(inv_dir / "pipe.yml")

    secret_file = inv_dir / "secrets.yml"
    secret_file.write_text(f"tok: \x1b[31m{token}\x1b[0m\u202e\x00\n", encoding="utf-8")
    findings = v.check_secrets(inv_dir)
    assert len(findings) == 2
    by_line = {f["line"]: f for f in findings}
    assert "byte limit" in by_line[0]["excerpt"]
    assert by_line[1]["excerpt"] == f"tok: {token}"

    missing = tmp_path / "missing\x1b[31m\u202e.yml"
    missing_findings = v.check_secrets(missing)
    assert "\x1b" not in missing_findings[0]["file"]
    assert "\u202e" not in missing_findings[0]["file"]


def test_main_cli_guards(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    for bad_host in (
        "",
        " prod-phone",
        "prod-phone ",
        "prod\x00phone",
        "prod\u202ephone",
        "prod\x1b[31m",
        "prod\ud800",
    ):
        monkeypatch.setattr(sys, "argv", ["validate_site_identity.py", "--host", bad_host])
        assert v.main() == 2
        err = capsys.readouterr().err
        assert "\x00" not in err
        assert "\x1b" not in err
        assert "\u202e" not in err

    fake_si = type(
        "SI",
        (),
        {
            "resolve_inventory_paths": staticmethod(lambda repo_root: []),
            "load_site_identity": staticmethod(lambda force_refresh, repo_root: _prod_site()),
        },
    )()
    monkeypatch.setattr(v, "_load_si", lambda: fake_si)
    monkeypatch.setattr(sys, "argv", ["validate_site_identity.py"])
    assert v.main() == 2
    assert "no inventory paths" in capsys.readouterr().err

    monkeypatch.setattr(sys, "argv", ["validate_site_identity.py", "--warn-only"])
    assert v.main() == 0
    capsys.readouterr()

    @dataclass(frozen=True)
    class _NanDev:
        alias: str = "prod-phone"
        ansible_host: str = "198.18.0.50"
        device_usb_serial: str = "REALSERIAL001"
        device_lan_ip: str = "10.0.0.50"
        device_phone_number: str = "-"
        device_label: str = "lbl"
        ansible_port: float = float("nan")
        ansible_user: str = "termux"
        stayturgid_automation_mode: str = "native"

    nan_site = _Site(
        telegram_allowed_users=(),
        telegram_home_channel="",
        devices={"prod-phone": _NanDev()},
        control_node=_Ctrl(lan_ip="10.0.0.1", tailscale_ip="198.18.0.1"),
    )
    nan_si = type(
        "SI",
        (),
        {
            "resolve_inventory_paths": staticmethod(lambda repo_root: [Path("hosts.yml")]),
            "load_site_identity": staticmethod(lambda force_refresh, repo_root: nan_site),
        },
    )()
    monkeypatch.setattr(v, "_load_si", lambda: nan_si)
    for argv in (
        ["validate_site_identity.py", "--host", "prod-phone", "--json"],
        ["validate_site_identity.py", "--json"],
    ):
        monkeypatch.setattr(sys, "argv", argv)
        assert v.main() == 2
        assert "Out of range float" in capsys.readouterr().err

    def _raise_kb():
        raise KeyboardInterrupt

    monkeypatch.setattr(v, "_run_main", _raise_kb)
    assert v.main() == 130

    for exc in (
        OSError("boom\x1b[31m\u202e"),
        ValueError("bad\x1b[31m\u202e"),
        OverflowError("big\x1b[31m\u202e"),
        RecursionError("deep\x1b[31m\u202e"),
    ):

        def _raise_exc(_exc=exc):
            raise _exc

        monkeypatch.setattr(v, "_run_main", _raise_exc)
        assert v.main() == 2
        err = capsys.readouterr().err
        assert "\x1b" not in err
        assert "\u202e" not in err
