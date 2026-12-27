"""Tests for fireos-device Google Play stack helpers."""

from __future__ import annotations

import importlib
import io
import os
import stat
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "control" / "lib"))
import hd8_google_stack as hgs


def test_parse_version_code():
    text = "    versionCode=243530013 minSdk=23 targetSdk=34\n"
    assert hgs.parse_version_code(text) == 243530013


def test_needs_gms_downgrade_off_by_default(monkeypatch):
    monkeypatch.delenv("STAYTURGID_HD8_PIN_GMS", raising=False)
    assert hgs.pin_gms_enabled() is False
    # Default: do not force-downgrade modern GMS.
    assert hgs.needs_gms_downgrade(262434022) is False
    assert hgs.needs_gms_downgrade(243530013) is False
    assert hgs.needs_gms_downgrade(None) is False


def test_needs_gms_downgrade_when_pin_enabled(monkeypatch):
    monkeypatch.setenv("STAYTURGID_HD8_PIN_GMS", "1")
    assert hgs.pin_gms_enabled() is True
    assert hgs.needs_gms_downgrade(262434022) is True
    assert hgs.needs_gms_downgrade(243530013) is False


def test_needs_play_downgrade(monkeypatch):
    monkeypatch.delenv("STAYTURGID_HD8_PIN_GMS", raising=False)
    assert hgs.needs_play_downgrade(85212620) is False
    monkeypatch.setenv("STAYTURGID_HD8_PIN_GMS", "1")
    assert hgs.needs_play_downgrade(85212620) is True
    assert hgs.needs_play_downgrade(84262300) is False


def test_needs_gsf_reinstall():
    assert hgs.needs_gsf_reinstall("9-6957767") is True
    assert hgs.needs_gsf_reinstall("10-6494331") is False
    assert hgs.needs_gsf_reinstall(None) is True


def test_ensure_fire_tools_zip_skips_when_present(tmp_path, monkeypatch):
    zip_path = tmp_path / "Fire-Tools.zip"
    zip_path.write_bytes(b"x" * 1_000_001)
    calls = []

    def boom(*a, **k):
        calls.append(1)
        raise AssertionError("curl must not run when cache is warm")

    monkeypatch.setattr(hgs.subprocess, "run", boom)
    hgs._ensure_fire_tools_zip(zip_path)
    assert calls == []


def test_ensure_fire_tools_zip_downloads_under_lock(tmp_path, monkeypatch):
    zip_path = tmp_path / "Fire-Tools.zip"
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        # Write the -o target (unique .part path).
        out = cmd[cmd.index("-o") + 1]
        Path(out).write_bytes(b"y" * 1_000_001)
        return type("R", (), {"returncode": 0})()

    monkeypatch.setattr(hgs.subprocess, "run", fake_run)
    hgs._ensure_fire_tools_zip(zip_path)
    assert zip_path.is_file() and zip_path.stat().st_size > 1_000_000
    assert any("curl" in c for c in calls)
    assert (tmp_path / "Fire-Tools.lock").is_file() or list(tmp_path.glob("*.lock"))


def _write_zip_entry(
    zf: zipfile.ZipFile, name: str, data: bytes, *, mode: int | None = None, compress: int = zipfile.ZIP_DEFLATED
) -> None:
    info = zipfile.ZipInfo(name)
    info.compress_type = compress
    if mode is not None:
        info.external_attr = mode << 16
    zf.writestr(info, data)


def _spoof_zip_uncompressed_size(zip_path: Path, fake_size: int) -> None:
    raw = bytearray(zip_path.read_bytes())
    # Patch Local File Header uncompressed size (offset 22 from PK\x03\x04).
    lfh = raw.index(b"PK\x03\x04")
    struct.pack_into("<I", raw, lfh + 22, fake_size)
    # Patch Central Directory Header uncompressed size (offset 24 from PK\x01\x02).
    cdh = raw.index(b"PK\x01\x02")
    struct.pack_into("<I", raw, cdh + 24, fake_size)
    zip_path.write_bytes(bytes(raw))


@pytest.mark.parametrize(
    "bad_name",
    [
        "../../evil.apk",
        "../evil.apk",
        "/abs/evil.apk",
        "a\\..\\evil.apk",
        "./base.apk",
        "sub/base\u202e.apk",
        "C:evil.apk",
        "dir/bad.apk/",
    ],
)
def test_extract_apkm_splits_rejects_unsafe_names(tmp_path, bad_name):
    archive = tmp_path / "bundle.apkm"
    with zipfile.ZipFile(archive, "w") as zf:
        _write_zip_entry(zf, bad_name, b"payload")
    dest = tmp_path / "out"
    with pytest.raises(ValueError):
        hgs._extract_apkm_splits(archive, dest)
    assert not list(dest.glob("*.apk"))


def test_zip_info_rejects_nul_byte_name():
    info = zipfile.ZipInfo("sub/base.apk")
    info.filename = "sub/base\x00.apk"
    with pytest.raises(ValueError, match="control"):
        hgs._validate_zip_info(info)


def test_extract_apkm_splits_rejects_symlink_entry(tmp_path):
    archive = tmp_path / "bundle.apkm"
    with zipfile.ZipFile(archive, "w") as zf:
        _write_zip_entry(zf, "evil.apk", b"/etc/passwd", mode=stat.S_IFLNK | 0o777)
    with pytest.raises(ValueError, match="symlink"):
        hgs._extract_apkm_splits(archive, tmp_path / "out")


def test_extract_apkm_splits_rejects_spoofed_zip_bomb(tmp_path, monkeypatch):
    monkeypatch.setattr(hgs, "MAX_ARCHIVE_MEMBER_BYTES", 64)
    archive = tmp_path / "bomb.apkm"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_zip_entry(zf, "base.apk", b"A" * 1024, compress=zipfile.ZIP_DEFLATED)
    dest = tmp_path / "out"
    with pytest.raises(ValueError, match="max size"):
        hgs._extract_apkm_splits(archive, dest)
    assert not list(dest.iterdir())

    # On-disk spoofed header: stdlib ZipExtFile raises BadZipFile and temp file is cleaned up.
    _spoof_zip_uncompressed_size(archive, 8)
    with pytest.raises(zipfile.BadZipFile):
        hgs._extract_apkm_splits(archive, dest)
    assert not list(dest.iterdir())

    # Defense-in-depth: even if stream yields more bytes than spoofed header, cap stops extraction.
    monkeypatch.setattr(zipfile.ZipFile, "open", lambda self, info, mode="r": io.BytesIO(b"A" * 1024))
    with pytest.raises(ValueError, match="max extracted size"):
        hgs._extract_apkm_splits(archive, dest)
    assert not list(dest.iterdir())


def test_extract_apkm_splits_rejects_total_size_and_split_limit(tmp_path, monkeypatch):
    archive_total = tmp_path / "total.apkm"
    with zipfile.ZipFile(archive_total, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_zip_entry(zf, "a.apk", b"x" * 50)
        _write_zip_entry(zf, "b.apk", b"y" * 50)
    monkeypatch.setattr(hgs, "MAX_TOTAL_EXTRACT_BYTES", 80)
    with pytest.raises(ValueError, match="total"):
        hgs._extract_apkm_splits(archive_total, tmp_path / "out_total")

    monkeypatch.setattr(hgs, "MAX_TOTAL_EXTRACT_BYTES", 1024 * 1024)
    monkeypatch.setattr(hgs, "MAX_APK_SPLITS", 2)
    archive_count = tmp_path / "count.apkm"
    with zipfile.ZipFile(archive_count, "w") as zf:
        for i in range(3):
            _write_zip_entry(zf, f"split_{i}.apk", b"ok")
    with pytest.raises(ValueError, match="split count"):
        hgs._extract_apkm_splits(archive_count, tmp_path / "out_count")


def test_extract_apkm_splits_rejects_duplicate_basenames(tmp_path):
    archive = tmp_path / "dup.apkm"
    with zipfile.ZipFile(archive, "w") as zf:
        _write_zip_entry(zf, "dir1/base.apk", b"one")
        _write_zip_entry(zf, "dir2/Base.apk", b"two")
    with pytest.raises(ValueError, match="duplicate"):
        hgs._extract_apkm_splits(archive, tmp_path / "out")


def test_extract_apkm_splits_returns_only_verified_targets_and_refuses_symlink_target(tmp_path):
    archive = tmp_path / "good.apkm"
    with zipfile.ZipFile(archive, "w") as zf:
        _write_zip_entry(zf, "splits/base.apk", b"apk-base", mode=stat.S_IFREG | 0o644)
        _write_zip_entry(zf, "splits/config.apk", b"apk-cfg", mode=stat.S_IFREG | 0o644)
        _write_zip_entry(zf, "info.json", b"{}")
    dest = tmp_path / "out"
    dest.mkdir()
    stray = dest / "stray.apk"
    stray.write_bytes(b"stray")
    extracted = hgs._extract_apkm_splits(archive, dest)
    assert [p.name for p in extracted] == ["base.apk", "config.apk"]
    assert stray not in extracted
    assert all((p.stat().st_mode & 0o777) == 0o644 for p in extracted)

    (dest / "base.apk").unlink()
    (dest / "base.apk").symlink_to(stray)
    with pytest.raises(ValueError, match="symlink|non-regular"):
        hgs._extract_apkm_splits(archive, dest)


def test_extract_and_apkm_refuse_symlink_archives(tmp_path):
    real_zip = tmp_path / "real.zip"
    with zipfile.ZipFile(real_zip, "w") as zf:
        _write_zip_entry(zf, "base.apk", b"data")
    link_zip = tmp_path / "link.zip"
    link_zip.symlink_to(real_zip)

    with pytest.raises(ValueError, match="regular"):
        hgs._extract_apkm_splits(link_zip, tmp_path / "out1")
    with pytest.raises(ValueError, match="regular"):
        hgs._apkm_from_fire_tools(link_zip, "base.apk", tmp_path / "out2")


def test_apkm_from_fire_tools_rejects_traversal_symlink_and_bomb(tmp_path, monkeypatch):
    archive = tmp_path / "ft.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_zip_entry(zf, "Fire-Tools/Gapps/link.apkm", b"target", mode=stat.S_IFLNK | 0o777)
        _write_zip_entry(zf, "Fire-Tools/Gapps/big.apkm", b"Z" * 512, compress=zipfile.ZIP_DEFLATED)
    work = tmp_path / "work"

    with pytest.raises(ValueError):
        hgs._apkm_from_fire_tools(archive, "../../evil.apk", work)
    with pytest.raises(ValueError, match="symlink"):
        hgs._apkm_from_fire_tools(archive, "Fire-Tools/Gapps/link.apkm", work)

    bomb = tmp_path / "ft_bomb.zip"
    with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_zip_entry(zf, "Fire-Tools/Gapps/big.apkm", b"Z" * 512, compress=zipfile.ZIP_DEFLATED)
    _spoof_zip_uncompressed_size(bomb, 4)
    monkeypatch.setattr(hgs, "MAX_ARCHIVE_MEMBER_BYTES", 64)
    with pytest.raises(zipfile.BadZipFile):
        hgs._apkm_from_fire_tools(bomb, "Fire-Tools/Gapps/big.apkm", work)
    assert not (work / "big.apkm").exists()

    monkeypatch.setattr(zipfile.ZipFile, "open", lambda self, info, mode="r": io.BytesIO(b"Z" * 512))
    with pytest.raises(ValueError, match="max extracted size"):
        hgs._apkm_from_fire_tools(bomb, "Fire-Tools/Gapps/big.apkm", work)
    assert not (work / "big.apkm").exists()


def test_ensure_fire_tools_zip_refuses_symlink_zip_and_lock_and_fifo_lock(tmp_path):
    target = tmp_path / "real.zip"
    target.write_bytes(b"z" * 1_000_001)
    zip_link = tmp_path / "Fire-Tools.zip"
    zip_link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink|regular"):
        hgs._ensure_fire_tools_zip(zip_link)

    zip_link.unlink()
    lock_path = tmp_path / "Fire-Tools.lock"
    lock_target = tmp_path / "other"
    lock_target.write_bytes(b"")
    lock_path.symlink_to(lock_target)
    with pytest.raises(ValueError, match="symlink"):
        hgs._ensure_fire_tools_zip(zip_link)

    lock_path.unlink()
    os.mkfifo(lock_path)
    with pytest.raises(ValueError, match="regular"):
        hgs._ensure_fire_tools_zip(zip_link)


def test_ensure_fire_tools_zip_lock_mode_and_curl_flags_and_cleanup(tmp_path, monkeypatch):
    zip_path = tmp_path / "Fire-Tools.zip"
    lock_path = tmp_path / "Fire-Tools.lock"
    lock_path.write_bytes(b"")
    os.chmod(lock_path, 0o644)
    seen_cmds = []
    seen_kw = []

    def fail_run(cmd, **kw):
        seen_cmds.append(cmd)
        seen_kw.append(kw)
        out = cmd[cmd.index("-o") + 1]
        Path(out).write_bytes(b"partial")
        return type("R", (), {"returncode": 22, "stderr": "HTTP 404"})()

    monkeypatch.setattr(hgs.subprocess, "run", fail_run)
    with pytest.raises(RuntimeError, match="curl download failed"):
        hgs._ensure_fire_tools_zip(zip_path)

    cmd = seen_cmds[0]
    assert "--proto" in cmd and cmd[cmd.index("--proto") + 1] == "=https"
    assert "--tlsv1.2" in cmd
    assert "--" in cmd
    assert cmd[-1] == hgs.FIRE_TOOLS_ZIP_URL
    kw = seen_kw[0]
    assert kw["stdin"] is subprocess.DEVNULL
    assert kw["capture_output"] is True
    assert kw["text"] is True
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"
    assert kw["check"] is False
    assert kw["timeout"] == 300
    assert (lock_path.stat().st_mode & 0o777) == 0o600
    assert not zip_path.exists()
    assert not list(tmp_path.glob("*.part"))

    def bool_rc_run(cmd, **kw):
        return type("R", (), {"returncode": False, "stderr": ""})()

    monkeypatch.setattr(hgs.subprocess, "run", bool_rc_run)
    with pytest.raises(RuntimeError, match="curl download failed"):
        hgs._ensure_fire_tools_zip(zip_path)
    assert not list(tmp_path.glob("*.part"))


@pytest.mark.parametrize("bad_device", ["", "-d", "--help", "127.0.0.1:5555; id", "dev\n1", "dev\x00", "dev\u202e"])
def test_adb_rejects_invalid_device(bad_device):
    def noop(cmd):
        raise AssertionError("run_command must not execute")

    with pytest.raises(ValueError):
        hgs.adb_shell(noop, bad_device, "echo", "ok")
    with pytest.raises(ValueError):
        hgs._install_apk(noop, bad_device, Path("base.apk"))


@pytest.mark.parametrize(
    "bad_pkg", ["", "-rf", "com.example;id", "com.example$(id)", "single", "com..gms", "com.a.b\n"]
)
def test_adb_rejects_invalid_package(bad_pkg):
    def noop(cmd):
        raise AssertionError("run_command must not execute")

    with pytest.raises(ValueError):
        hgs.package_version_code(noop, "192.0.2.1:5555", bad_pkg)
    with pytest.raises(ValueError):
        hgs.package_version_name(noop, "192.0.2.1:5555", bad_pkg)
    with pytest.raises(ValueError):
        hgs.deviceidle_whitelist_add(noop, "192.0.2.1:5555", bad_pkg)


def test_adb_env_and_apk_path_validation(monkeypatch):
    def noop(cmd):
        raise AssertionError("run_command must not execute")

    monkeypatch.setattr(os, "environ", {**os.environ, "STAYTURGID_ADB": "adb\x00bad"})
    with pytest.raises(ValueError):
        hgs._adb()
    monkeypatch.undo()

    with pytest.raises(ValueError):
        hgs._install_apk(noop, "192.0.2.1:5555", Path(""))
    with pytest.raises(ValueError):
        hgs._install_apk(noop, "192.0.2.1:5555", Path("bad\x00.apk"))
    with pytest.raises(ValueError):
        hgs._install_splits(noop, "192.0.2.1:5555", [Path("ok.apk"), Path("bad\x00.apk")])


@pytest.mark.parametrize("bad_rc", [False, True, "0", None])
def test_strict_returncode_rejects_non_int_and_bool(bad_rc):
    def fake_run(cmd):
        return bad_rc, "versionCode=243530013\nversionName=10-6494331\nalready", ""

    assert hgs.package_version_code(fake_run, "192.0.2.1:5555", hgs.GMS_PKG) is None
    assert hgs.package_version_name(fake_run, "192.0.2.1:5555", hgs.GSF_PKG) is None
    assert hgs.deviceidle_whitelist_add(fake_run, "192.0.2.1:5555", hgs.GMS_PKG) is False


def test_bool_version_codes_and_parse_version_code_validation(monkeypatch):
    monkeypatch.delenv("STAYTURGID_HD8_PIN_GMS", raising=False)
    for bad in (True, False, "262434022"):
        with pytest.raises(TypeError):
            hgs.needs_gms_downgrade(bad)
        with pytest.raises(TypeError):
            hgs.needs_play_downgrade(bad)

    with pytest.raises(TypeError):
        hgs.parse_version_code(None)
    assert hgs.parse_version_code("versionCode=\u0662\u0664\u0663 minSdk=23\n") is None
    assert hgs.parse_version_code("versionCode=243530013\u0662 minSdk=23\n") is None


@pytest.mark.parametrize("bad_home", [None, "", "   ", "relative/home", "bad\x00home", "bad\nhome"])
def test_invalid_home_does_not_crash_or_fallback_to_pwd(monkeypatch, bad_home):
    if bad_home is None:
        monkeypatch.delenv("HOME", raising=False)
    elif "\x00" in bad_home:
        monkeypatch.setattr(os, "environ", {**os.environ, "HOME": bad_home})
    else:
        monkeypatch.setenv("HOME", bad_home)
    with pytest.raises(ValueError, match="HOME"):
        hgs._resolve_cache_dir(None)

    reloaded = importlib.reload(hgs)
    try:
        assert reloaded.FIRE_TOOLS_CACHE is None
        with pytest.raises(ValueError, match="HOME"):
            reloaded._resolve_cache_dir(None)
    finally:
        monkeypatch.undo()
        importlib.reload(hgs)


def test_resolve_cache_dir_honors_monkeypatched_cache(tmp_path, monkeypatch):
    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.setattr(hgs, "FIRE_TOOLS_CACHE", tmp_path)
    assert hgs._resolve_cache_dir(None) == tmp_path
