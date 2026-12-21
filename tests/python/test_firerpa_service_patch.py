"""Tests for the version-keyed, hash-guarded FIRERPA driver-archive patch."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
PATCHER_PATH = REPO / "ansible_collections/stayturgid/firerpa/roles/firerpa/files" / "firerpa_service_patch.py"
SPEC = importlib.util.spec_from_file_location("firerpa_service_patch", PATCHER_PATH)
assert SPEC and SPEC.loader
patcher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(patcher)


# Synthetic stand-ins, the same width as the real 12-byte (six code unit) prologue
# so the fixture exercises the same same-length replacement the real patch performs.
TEST_ORIGINAL = bytes.fromhex("aa01aa02aa03aa04aa05aa06")
TEST_PATCHED = bytes.fromhex("bb01bb02bb03bb04bb05bb06")


def _fake_dex(prologue: bytes) -> bytes:
    dex = bytearray(b"dex\n035\0" + b"\0" * 120)
    dex[64 : 64 + len(prologue)] = prologue
    patcher._repair_dex_header(dex)
    return bytes(dex)


def _spec(original_dex: bytes, patched_dex: bytes, **overrides: str) -> object:
    fields = {
        "original_dex_sha256": hashlib.sha256(original_dex).hexdigest(),
        "patched_dex_sha256": hashlib.sha256(patched_dex).hexdigest(),
        "signed_archive_sha256": "unused",
        "patched_archive_sha256": "unused",
        "original_prologue": TEST_ORIGINAL,
        "patched_prologue": TEST_PATCHED,
    }
    fields.update(overrides)
    return patcher.DriverPatch(**fields)


def _patched_fake(original: bytes) -> bytes:
    expected = bytearray(original)
    expected[64 : 64 + len(TEST_ORIGINAL)] = TEST_PATCHED
    patcher._repair_dex_header(expected)
    return bytes(expected)


def _driver_zip(dex: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as driver:
        driver.writestr("classes.dex", dex)
    return buffer.getvalue()


def _rezip(driver: bytes, dex: bytes) -> bytes:
    """``driver`` with classes.dex replaced, keeping its ZipInfo as the patcher does."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(driver)) as zin, zipfile.ZipFile(buffer, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info, dex)
    return buffer.getvalue()


def _server_tarball(path: Path, member_name: str, data: bytes) -> Path:
    member = tarfile.TarInfo(member_name)
    member.size = len(data)
    with tarfile.open(path, "w:gz") as archive:
        archive.addfile(member, io.BytesIO(data))
    return path


def test_patch_dex_changes_prologue_and_repairs_header():
    original = _fake_dex(TEST_ORIGINAL)
    expected = _patched_fake(original)

    result, changed = patcher.patch_dex(original, _spec(original, expected))

    assert changed is True
    assert result == expected
    assert result[12:32] == hashlib.sha1(result[32:]).digest()
    assert int.from_bytes(result[8:12], "little") == zlib.adler32(result[12:])


def test_patch_dex_is_idempotent_for_patched_hash():
    patched = _fake_dex(TEST_PATCHED)
    spec = _spec(patched, patched, original_dex_sha256="not-the-input-hash")

    result, changed = patcher.patch_dex(patched, spec)

    assert result == patched
    assert changed is False


def test_patch_dex_rejects_unknown_binary():
    unknown = _fake_dex(b"\0" * len(TEST_ORIGINAL))
    spec = _spec(_fake_dex(TEST_ORIGINAL), _fake_dex(TEST_PATCHED))

    with pytest.raises(patcher.PatchError, match="unsupported FIRERPA classes.dex"):
        patcher.patch_dex(unknown, spec)


def test_patch_dex_fails_closed_when_the_prologue_is_not_unique():
    dex = bytearray(_fake_dex(TEST_ORIGINAL))
    dex[80 : 80 + len(TEST_ORIGINAL)] = TEST_ORIGINAL
    patcher._repair_dex_header(dex)
    duplicated = bytes(dex)

    with pytest.raises(patcher.PatchError, match="exactly one getUiAutomation"):
        patcher.patch_dex(duplicated, _spec(duplicated, duplicated, patched_dex_sha256="unused"))


def test_patch_dex_fails_closed_when_the_patched_prologue_already_appears():
    dex = bytearray(_fake_dex(TEST_ORIGINAL))
    dex[80 : 80 + len(TEST_PATCHED)] = TEST_PATCHED
    patcher._repair_dex_header(dex)
    mixed = bytes(dex)

    with pytest.raises(patcher.PatchError, match="already appears"):
        patcher.patch_dex(mixed, _spec(mixed, mixed, patched_dex_sha256="unused"))


def test_patch_dex_rejects_a_mismatched_patched_hash():
    original = _fake_dex(TEST_ORIGINAL)

    with pytest.raises(patcher.PatchError, match="SHA-256 mismatch"):
        patcher.patch_dex(original, _spec(original, original, patched_dex_sha256="0" * 64))


def test_patch_driver_archive_and_tar_lookup(tmp_path):
    original = _fake_dex(TEST_ORIGINAL)
    expected = _patched_fake(original)
    archive_path = _server_tarball(
        tmp_path / "server.tar.gz", "server/lib/python3.12/site-packages/lamda/aab.zip", _driver_zip(original)
    )

    extracted = patcher.driver_archive_from_server_archive(archive_path)
    expected_archive = _rezip(extracted, expected)
    spec = _spec(original, expected, patched_archive_sha256=hashlib.sha256(expected_archive).hexdigest())
    result, changed = patcher.patch_driver_archive(extracted, spec)

    assert changed is True
    assert result == expected_archive
    with zipfile.ZipFile(io.BytesIO(result)) as driver:
        assert driver.read("classes.dex") == expected
    assert patcher.patch_driver_archive(result, spec) == (result, False), "already-patched input is a no-op"


def test_patch_driver_archive_rejects_output_the_device_would_refuse():
    """The lifecycle pins the patched aab.zip bytes; a mismatch must fail here, off-device."""
    original = _fake_dex(TEST_ORIGINAL)
    spec = _spec(original, _patched_fake(original), patched_archive_sha256="0" * 64)

    with pytest.raises(patcher.PatchError, match="aab.zip SHA-256 mismatch"):
        patcher.patch_driver_archive(_driver_zip(original), spec)


@pytest.mark.parametrize("minor", ["3.12", "3.13", "3.15"])
def test_driver_lookup_follows_the_embedded_python_minor(tmp_path, minor):
    """Upstream picks the embedded runtime's minor; no single minor is hard-coded."""
    data = _driver_zip(_fake_dex(TEST_ORIGINAL))
    archive_path = _server_tarball(
        tmp_path / "server.tar.gz", f"server/lib/python{minor}/site-packages/lamda/aab.zip", data
    )

    assert patcher.driver_archive_from_server_archive(archive_path) == data


def test_driver_archive_lookup_rejects_a_v10_0_layout(tmp_path):
    """A pre-v10.9 tarball must fail closed, not silently patch the wrong member."""
    archive_path = _server_tarball(
        tmp_path / "old.tar.gz",
        "server/lib/python3.9/site-packages/lamda/service.jar",
        _driver_zip(_fake_dex(TEST_ORIGINAL)),
    )

    with pytest.raises(patcher.PatchError, match="exactly one lib/python3.N/site-packages/lamda/aab.zip"):
        patcher.driver_archive_from_server_archive(archive_path)


# --- keyed by version: an unvetted release fails closed ----------------------


def test_an_unknown_version_is_refused_with_the_entry_to_add():
    driver = _driver_zip(_fake_dex(TEST_ORIGINAL))

    with pytest.raises(patcher.PatchError) as error:
        patcher.driver_patch_for("99.0", driver)

    message = str(error.value)
    assert "FIRERPA 99.0 has no entry in SUPPORTED_DRIVERS" in message
    assert "SUPPORTED_DRIVERS['99.0']" in message
    assert "check that the getUiAutomation() patch still applies" in message
    assert hashlib.sha256(driver).hexdigest() in message, "the error must hand over the new driver's hash"
    assert "firerpa_lifecycle.py" in message


def test_a_known_version_with_different_driver_bytes_is_refused():
    """A re-published release must not reuse a stale entry."""
    with pytest.raises(patcher.PatchError, match="does not match SUPPORTED_DRIVERS\\['10.9'\\]"):
        patcher.driver_patch_for("10.9", _driver_zip(_fake_dex(TEST_ORIGINAL)))


def test_main_fails_closed_on_an_unknown_version_without_writing_output(tmp_path, capsys):
    archive_path = _server_tarball(
        tmp_path / "server.tar.gz",
        "server/lib/python3.12/site-packages/lamda/aab.zip",
        _driver_zip(_fake_dex(TEST_ORIGINAL)),
    )
    output = tmp_path / "patched.zip"

    with pytest.raises(SystemExit) as exit_info:
        patcher.main(["--archive", str(archive_path), "--version", "99.0", "--output", str(output)])

    assert exit_info.value.code == 1
    assert "FIRERPA 99.0 has no entry" in capsys.readouterr().err
    assert not output.exists()


# --- the vetted entries ------------------------------------------------------

# Method index of the instrumentation class's getUiAutomation(I) in each classes.dex.
# A new SUPPORTED_DRIVERS entry has to name its index here or this test fails.
FLAG_AWARE_METHOD = {
    "10.9": 0x0CF4,
    "10.12": 0x0D00,
    "10.14": 0x0916,
}


def test_every_vetted_release_has_a_decoded_prologue_expectation():
    assert set(FLAG_AWARE_METHOD) == set(patcher.SUPPORTED_DRIVERS)


def test_real_prologues_are_the_same_length_and_distinct():
    # A same-length replacement is what keeps every branch target, try range and
    # DEX offset valid without touching the code_item header.
    for spec in patcher.SUPPORTED_DRIVERS.values():
        assert len(spec.original_prologue) == len(spec.patched_prologue) == 12
        assert spec.original_prologue != spec.patched_prologue


@pytest.mark.parametrize("version", sorted(FLAG_AWARE_METHOD))
def test_real_patched_prologue_delegates_to_the_flag_aware_overload(version):
    """Decode the hand-assembled bytes so they cannot drift from their intent.

    const/4 v0, 1; invoke-virtual {v5, v0}, getUiAutomation(I); move-result-object v0;
    return-object v0
    """
    p = patcher.SUPPORTED_DRIVERS[version].patched_prologue

    # const/4 v0, #1  -> op 0x12, low nibble = register 0, high nibble = literal 1
    assert p[0] == 0x12
    assert p[1] & 0x0F == 0  # v0
    assert p[1] >> 4 == 1  # FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES

    # invoke-virtual {v5, v0}, method@index  (format 35c)
    assert p[2] == 0x6E
    assert p[3] >> 4 == 2  # two argument registers
    assert struct.unpack_from("<H", p, 4)[0] == FLAG_AWARE_METHOD[version]  # flag-aware overload
    assert p[6] & 0x0F == 5  # first register is v5 == this
    assert p[6] >> 4 == 0  # second register is v0, the flag

    assert p[8] == 0x0C and p[9] == 0x00  # move-result-object v0
    assert p[10] == 0x11 and p[11] == 0x00  # return-object v0


@pytest.mark.parametrize("version", sorted(FLAG_AWARE_METHOD))
def test_real_original_prologue_is_the_cache_check_it_replaces(version):
    """const/4 v0, 0; iget-object v1, v5, b; if-eqz v1, +3; return-object v1."""
    o = patcher.SUPPORTED_DRIVERS[version].original_prologue

    assert o[0] == 0x12 and o[1] == 0x00  # const/4 v0, #0
    assert o[2] == 0x54  # iget-object
    assert o[3] & 0x0F == 1 and o[3] >> 4 == 5  # v1, v5
    assert o[6] == 0x38 and o[7] == 0x01  # if-eqz v1
    assert struct.unpack_from("<h", o, 8)[0] == 3  # +3 units
    assert o[10] == 0x11 and o[11] == 0x01  # return-object v1


# --- hardening: archive/DEX bounds, safe I/O, sanitizer, and benchmarks ------

import errno
import gzip
import os
import stat
import sys
import time
from types import SimpleNamespace


def _join(*parts: str) -> str:
    return "".join(parts)


def _full_header_dex(prologue: bytes) -> bytes:
    dex = bytearray(b"dex\n035\0" + b"\0" * 120)
    dex[32:36] = len(dex).to_bytes(4, "little")
    dex[36:40] = (112).to_bytes(4, "little")
    dex[40:44] = (0x12345678).to_bytes(4, "little")
    dex[64 : 64 + len(prologue)] = prologue
    patcher._repair_dex_header(dex)
    return bytes(dex)


def _tar_with_entries(path: Path, entries: list[tuple[str, bytes, bytes, str]]) -> Path:
    """Create a .tar.gz with (name, payload, tar_type, linkname) entries."""
    with tarfile.open(path, "w:gz") as archive:
        for name, data, ttype, linkname in entries:
            info = tarfile.TarInfo(name)
            info.type = ttype
            info.linkname = linkname
            if ttype in (tarfile.REGTYPE, tarfile.AREGTYPE):
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data) if data else None)
    return path


def _zip_with_info(entries: list[tuple[zipfile.ZipInfo, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for info, data in entries:
            zf.writestr(info, data)
    return buf.getvalue()


@pytest.mark.parametrize(
    "bad_name",
    [
        "../evil.zip",
        "server/../lib/python3.12/site-packages/lamda/aab.zip",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "C:relative",
        "server\\lib\\aab.zip",
        "server/lib/aab.zip\r.txt",
        "server/lib/aab.zip\x1b.txt",
        "server/lib/aab.zip\n",
        "server/lib/aab\x85.zip",
        "server//lib/aab.zip",
        "server/./lib/aab.zip",
        "././server/lib/aab.zip",
        "a" * 256,
        "server/" + ("x" * 1025),
    ],
)
def test_tar_rejects_unsafe_member_names(tmp_path, bad_name):
    driver = _driver_zip(_fake_dex(TEST_ORIGINAL))
    archive_path = _tar_with_entries(
        tmp_path / "bad.tar.gz",
        [
            (bad_name, b"x", tarfile.REGTYPE, ""),
            ("server/lib/python3.12/site-packages/lamda/aab.zip", driver, tarfile.REGTYPE, ""),
        ],
    )
    with pytest.raises(patcher.PatchError):
        patcher.driver_archive_from_server_archive(archive_path)


def test_archive_member_name_validator_rejects_nul():
    with pytest.raises(patcher.PatchError, match="control characters"):
        patcher._validate_archive_member_name("server/lib/aab.zip\x00.txt", allow_leading_dot=True, allow_dir=False)


@pytest.mark.parametrize(
    ("ttype", "linkname"),
    [
        (tarfile.SYMTYPE, "target"),
        (tarfile.LNKTYPE, "target"),
        (tarfile.CHRTYPE, ""),
        (tarfile.BLKTYPE, ""),
        (tarfile.FIFOTYPE, ""),
    ],
)
def test_tar_rejects_symlinks_hardlinks_devices_and_fifos(tmp_path, ttype, linkname):
    driver = _driver_zip(_fake_dex(TEST_ORIGINAL))
    archive_path = _tar_with_entries(
        tmp_path / "special.tar.gz",
        [
            ("server/lib/python3.12/site-packages/lamda/aab.zip", driver, tarfile.REGTYPE, ""),
            ("server/special", b"", ttype, linkname),
        ],
    )
    with pytest.raises(patcher.PatchError, match="symlink|hardlink|device|FIFO"):
        patcher.driver_archive_from_server_archive(archive_path)


def test_tar_normalizes_leading_dot_and_rejects_duplicates(tmp_path):
    driver = _driver_zip(_fake_dex(TEST_ORIGINAL))
    ok = _server_tarball(
        tmp_path / "ok.tar.gz",
        "./server/lib/python3.12/site-packages/lamda/aab.zip",
        driver,
    )
    assert patcher.driver_archive_from_server_archive(ok) == driver

    dup = _tar_with_entries(
        tmp_path / "dup.tar.gz",
        [
            ("./server/dup.txt", b"1", tarfile.REGTYPE, ""),
            ("server/dup.txt", b"2", tarfile.REGTYPE, ""),
            ("server/lib/python3.12/site-packages/lamda/aab.zip", driver, tarfile.REGTYPE, ""),
        ],
    )
    with pytest.raises(patcher.PatchError, match="duplicate member"):
        patcher.driver_archive_from_server_archive(dup)


def test_tar_rejects_multiple_driver_archives(tmp_path):
    driver = _driver_zip(_fake_dex(TEST_ORIGINAL))
    archive_path = _tar_with_entries(
        tmp_path / "two.tar.gz",
        [
            ("server/lib/python3.12/site-packages/lamda/aab.zip", driver, tarfile.REGTYPE, ""),
            ("server/lib/python3.13/site-packages/lamda/aab.zip", driver, tarfile.REGTYPE, ""),
        ],
    )
    with pytest.raises(patcher.PatchError, match="exactly one"):
        patcher.driver_archive_from_server_archive(archive_path)


def test_tar_enforces_member_and_byte_caps(tmp_path, monkeypatch):
    driver = _driver_zip(_fake_dex(TEST_ORIGINAL))
    many = _tar_with_entries(
        tmp_path / "many.tar.gz",
        [
            ("a", b"1", tarfile.REGTYPE, ""),
            ("b", b"2", tarfile.REGTYPE, ""),
            ("server/lib/python3.12/site-packages/lamda/aab.zip", driver, tarfile.REGTYPE, ""),
        ],
    )
    monkeypatch.setattr(patcher, "_MAX_TAR_MEMBERS", 2)
    with pytest.raises(patcher.PatchError, match="member limit"):
        patcher.driver_archive_from_server_archive(many)
    monkeypatch.undo()

    monkeypatch.setattr(patcher, "_MAX_TAR_MEMBER_BYTES", 8)
    with pytest.raises(patcher.PatchError, match="byte limit"):
        patcher.driver_archive_from_server_archive(many)
    monkeypatch.undo()

    monkeypatch.setattr(patcher, "_MAX_TAR_TOTAL_BYTES", len(driver) + 1)
    with pytest.raises(patcher.PatchError, match="total uncompressed byte limit"):
        patcher.driver_archive_from_server_archive(many)
    monkeypatch.undo()

    monkeypatch.setattr(patcher, "_MAX_DRIVER_ARCHIVE_BYTES", len(driver) - 1)
    with pytest.raises(patcher.PatchError, match="lamda/aab.zip exceeds"):
        patcher.driver_archive_from_server_archive(many)
    monkeypatch.undo()

    monkeypatch.setattr(patcher, "_MAX_TAR_STREAM_BYTES", 512)
    with pytest.raises(patcher.PatchError, match="decompressed archive stream exceeds"):
        patcher.driver_archive_from_server_archive(many)


def test_tar_rejects_nonempty_dir_and_bad_gzip(tmp_path):
    bad_gz = tmp_path / "bad.tar.gz"
    bad_gz.write_bytes(b"not-gzip-data")
    with pytest.raises(patcher.PatchError, match="could not read FIRERPA archive"):
        patcher.driver_archive_from_server_archive(bad_gz)

    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        info = tarfile.TarInfo("dir/")
        info.type = tarfile.DIRTYPE
        info.size = 4
        tf.addfile(info, io.BytesIO(b"junk"))
    dir_gz = tmp_path / "dir.tar.gz"
    dir_gz.write_bytes(gzip.compress(raw_buf.getvalue()))
    with pytest.raises(patcher.PatchError, match="directory member must be empty"):
        patcher.driver_archive_from_server_archive(dir_gz)


@pytest.mark.parametrize(
    "bad_name",
    [
        "../classes.dex",
        "a/../classes.dex",
        "/classes.dex",
        "C:/classes.dex",
        "dir\\classes.dex",
        "classes.dex\x00",
        "classes.dex\n",
        "classes\x90.dex",
        "./classes.dex",
        "a//b",
    ],
)
def test_zip_rejects_unsafe_member_names(bad_name):
    dex = _fake_dex(TEST_ORIGINAL)
    spec = _spec(dex, _patched_fake(dex))
    payload = _zip_with_info([(zipfile.ZipInfo(bad_name), dex)])
    with pytest.raises(patcher.PatchError):
        patcher.patch_driver_archive(payload, spec)


def test_zip_rejects_duplicates_symlinks_specials_and_encrypted():
    dex = _fake_dex(TEST_ORIGINAL)
    spec = _spec(dex, _patched_fake(dex))

    with pytest.warns(UserWarning, match="Duplicate name"):
        dup = _zip_with_info([(zipfile.ZipInfo("classes.dex"), dex), (zipfile.ZipInfo("classes.dex"), dex)])
    with pytest.raises(patcher.PatchError, match="duplicate member"):
        patcher.patch_driver_archive(dup, spec)

    sym_info = zipfile.ZipInfo("link")
    sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
    sym_zip = _zip_with_info([(zipfile.ZipInfo("classes.dex"), dex), (sym_info, b"classes.dex")])
    with pytest.raises(patcher.PatchError, match="symlink"):
        patcher.patch_driver_archive(sym_zip, spec)

    fifo_info = zipfile.ZipInfo("pipe")
    fifo_info.external_attr = (stat.S_IFIFO | 0o600) << 16
    fifo_zip = _zip_with_info([(zipfile.ZipInfo("classes.dex"), dex), (fifo_info, b"")])
    with pytest.raises(patcher.PatchError, match="special file"):
        patcher.patch_driver_archive(fifo_zip, spec)

    chr_info = zipfile.ZipInfo("dev")
    chr_info.external_attr = (stat.S_IFCHR | 0o600) << 16
    chr_zip = _zip_with_info([(zipfile.ZipInfo("classes.dex"), dex), (chr_info, b"")])
    with pytest.raises(patcher.PatchError, match="special file"):
        patcher.patch_driver_archive(chr_zip, spec)

    enc_raw = bytearray(_zip_with_info([(zipfile.ZipInfo("classes.dex"), dex), (zipfile.ZipInfo("secret.bin"), b"x")]))
    cd_pos = enc_raw.rfind(b"PK\x01\x02")
    assert cd_pos != -1
    # General purpose bit flag sits at offset +8 in the central directory header.
    enc_raw[cd_pos + 8] |= 0x01
    with pytest.raises(patcher.PatchError, match="encrypted"):
        patcher.patch_driver_archive(bytes(enc_raw), spec)


def test_zip_enforces_count_size_total_and_ratio_caps(monkeypatch):
    dex = _fake_dex(TEST_ORIGINAL)
    spec = _spec(dex, _patched_fake(dex))
    payload = _zip_with_info([(zipfile.ZipInfo("classes.dex"), dex), (zipfile.ZipInfo("extra.txt"), b"hello world")])

    monkeypatch.setattr(patcher, "_MAX_ZIP_MEMBERS", 1)
    with pytest.raises(patcher.PatchError, match="member limit"):
        patcher.patch_driver_archive(payload, spec)
    monkeypatch.undo()

    monkeypatch.setattr(patcher, "_MAX_ZIP_MEMBER_BYTES", 10)
    with pytest.raises(patcher.PatchError, match="byte limit"):
        patcher.patch_driver_archive(payload, spec)
    monkeypatch.undo()

    monkeypatch.setattr(patcher, "_MAX_ZIP_TOTAL_BYTES", len(dex) + 2)
    with pytest.raises(patcher.PatchError, match="total uncompressed byte limit"):
        patcher.patch_driver_archive(payload, spec)
    monkeypatch.undo()

    # Deflated zeros trigger the compression ratio guard without huge test memory.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", dex)
        zf.writestr("zeros.bin", b"\0" * (1024 * 1024 + 4096))
    bomb_bytes = buf.getvalue()
    with pytest.raises(patcher.PatchError, match="compression ratio limit"):
        patcher.patch_driver_archive(bomb_bytes, spec)
    assert patcher._read_dex_sha256_safely(bomb_bytes) == "<unreadable>"


def test_zip_directory_entries_preserved_when_valid():
    dex = _full_header_dex(TEST_ORIGINAL)
    expected = _full_header_dex(TEST_PATCHED)
    dir_info = zipfile.ZipInfo("META-INF/")
    dir_info.external_attr = (stat.S_IFDIR | 0o755) << 16
    raw = _zip_with_info([(dir_info, b""), (zipfile.ZipInfo("classes.dex"), dex)])
    out_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as zin, zipfile.ZipFile(out_buf, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info, expected if info.filename == "classes.dex" else b"")
    expected_zip = out_buf.getvalue()
    spec = _spec(dex, expected, patched_archive_sha256=hashlib.sha256(expected_zip).hexdigest())
    result, changed = patcher.patch_driver_archive(raw, spec)
    assert changed is True
    assert result == expected_zip


def test_dex_bounds_and_checksum_validation(monkeypatch):
    valid = _full_header_dex(TEST_ORIGINAL)
    expected = _full_header_dex(TEST_PATCHED)
    spec = _spec(valid, expected)
    out, changed = patcher.patch_dex(valid, spec)
    assert changed is True
    assert out == expected

    # Too short.
    with pytest.raises(patcher.PatchError, match="invalid DEX size"):
        patcher.patch_dex(b"dex\n035\0" + b"\0" * 40, spec)

    # Bad magic / version digits / missing NUL.
    for hdr in (b"dey\n035\0", b"dex\n03a\0", b"dex\n035X"):
        bad = bytearray(valid)
        bad[:8] = hdr
        with pytest.raises(patcher.PatchError, match="invalid DEX header"):
            patcher.patch_dex(bytes(bad), spec)

    # Bad file_size, header_size, endian_tag, and partial zeroed header.
    for offset, bad_val in ((32, len(valid) + 1), (36, 100), (40, 0x78563412)):
        bad = bytearray(valid)
        bad[offset : offset + 4] = bad_val.to_bytes(4, "little")
        with pytest.raises(patcher.PatchError, match="invalid DEX header bounds"):
            patcher.patch_dex(bytes(bad), spec)
    partial = bytearray(valid)
    partial[32:36] = (0).to_bytes(4, "little")
    with pytest.raises(patcher.PatchError, match="invalid DEX header bounds"):
        patcher.patch_dex(bytes(partial), spec)

    # Bad Adler-32 checksum.
    bad_ck = bytearray(valid)
    bad_ck[8] ^= 0xFF
    with pytest.raises(patcher.PatchError, match="Adler-32 checksum mismatch"):
        patcher.patch_dex(bytes(bad_ck), spec)

    # Bad SHA-1 signature (with recomputed Adler-32).
    bad_sig = bytearray(valid)
    bad_sig[12] ^= 0xFF
    bad_sig[8:12] = (zlib.adler32(bad_sig[12:]) & 0xFFFFFFFF).to_bytes(4, "little")
    with pytest.raises(patcher.PatchError, match="SHA-1 signature mismatch"):
        patcher.patch_dex(bytes(bad_sig), spec)

    # Oversized DEX.
    monkeypatch.setattr(patcher, "_MAX_DEX_BYTES", len(valid) - 1)
    with pytest.raises(patcher.PatchError, match="invalid DEX size"):
        patcher.patch_dex(valid, spec)


def test_exact_primitive_type_guards():
    from typing import Any

    mod: Any = patcher
    dex = _fake_dex(TEST_ORIGINAL)
    spec = _spec(dex, _patched_fake(dex))
    with pytest.raises(patcher.PatchError, match="must be a string"):
        mod.driver_patch_for(123, b"")
    with pytest.raises(patcher.PatchError, match="must be bytes"):
        mod.driver_patch_for("10.9", bytearray(b"x"))
    with pytest.raises(patcher.PatchError, match="must be bytes"):
        mod.patch_dex(bytearray(dex), spec)
    with pytest.raises(patcher.PatchError, match="must be a bytearray"):
        mod._repair_dex_header(dex)
    with pytest.raises(patcher.PatchError, match="must be bytes"):
        mod.patch_driver_archive(bytearray(b"x"), spec)
    with pytest.raises(patcher.PatchError, match="must be bytes"):
        mod.write_atomic(Path("/tmp/x"), bytearray(b"x"))
    with pytest.raises(patcher.PatchError, match="pathlib.Path"):
        mod.driver_archive_from_server_archive("foo.tar.gz")
    with pytest.raises(patcher.PatchError, match="DriverPatch specification"):
        mod.patch_dex(dex, SimpleNamespace(**mod._asdict(spec)) if hasattr(mod, "_asdict") else SimpleNamespace())
    bad_spec = mod.DriverPatch(
        original_dex_sha256=hashlib.sha256(dex).hexdigest(),
        patched_dex_sha256="unused",
        signed_archive_sha256="unused",
        patched_archive_sha256="unused",
        original_prologue=b"short",
        patched_prologue=TEST_PATCHED,
    )
    with pytest.raises(patcher.PatchError, match="equal length"):
        mod.patch_dex(dex, bad_spec)


def test_driver_archive_pattern_rejects_trailing_newline():
    assert patcher.DRIVER_ARCHIVE_PATTERN.search("server/lib/python3.12/site-packages/lamda/aab.zip")
    assert patcher.DRIVER_ARCHIVE_PATTERN.search("server/lib/python3.12/site-packages/lamda/aab.zip\n") is None


def test_write_atomic_mode_fsync_replace_and_symlink_guards(tmp_path, monkeypatch):
    target = tmp_path / "nested" / "sub" / ("a" * 180 + ".zip")
    old_umask = os.umask(0o000)
    try:
        patcher.write_atomic(target, b"first")
    finally:
        os.umask(old_umask)
    assert target.read_bytes() == b"first"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    patcher.write_atomic(target, b"second")
    assert target.read_bytes() == b"second"

    # Ignored dir fsync errnos are tolerated; EIO propagates.
    real_fsync = os.fsync
    for ign in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
        monkeypatch.setattr(
            os,
            "fsync",
            lambda fd, _ign=ign: (
                (_ for _ in ()).throw(OSError(_ign, "ignored"))
                if stat.S_ISDIR(os.fstat(fd).st_mode)
                else real_fsync(fd)
            ),
        )
        patcher.write_atomic(tmp_path / f"ok-{ign}.zip", b"ok")
    monkeypatch.setattr(
        os,
        "fsync",
        lambda fd: (
            (_ for _ in ()).throw(OSError(errno.EIO, "boom")) if stat.S_ISDIR(os.fstat(fd).st_mode) else real_fsync(fd)
        ),
    )
    with pytest.raises(OSError) as exc_info:
        patcher.write_atomic(tmp_path / "fail.zip", b"bad")
    assert exc_info.value.errno == errno.EIO
    monkeypatch.setattr(os, "fsync", real_fsync)

    # Reject path traversal, NUL, invalid leaf, existing dir, symlinked parent, symlinked input, FIFO input.
    with pytest.raises(patcher.PatchError, match="\\.\\."):
        patcher.write_atomic(tmp_path / ".." / "escape.zip", b"x")
    with pytest.raises(patcher.PatchError, match="not a directory"):
        patcher.write_atomic(Path("/"), b"x")
    with pytest.raises(IsADirectoryError):
        patcher.write_atomic(tmp_path, b"x")
    with pytest.raises(patcher.PatchError, match="NUL"):
        patcher.write_atomic(Path(str(tmp_path) + "/a\x00b"), b"x")

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError) as elo:
        patcher.write_atomic(sym_dir / "out.zip", b"x")
    assert elo.value.errno in (errno.ELOOP, errno.ENOTDIR)

    real_file = tmp_path / "real.tar.gz"
    real_file.write_bytes(b"abc")
    sym_file = tmp_path / "sym.tar.gz"
    sym_file.symlink_to(real_file)
    with pytest.raises(patcher.PatchError, match="could not read FIRERPA archive"):
        patcher.driver_archive_from_server_archive(sym_file)

    fifo_path = tmp_path / "pipe.tar.gz"
    os.mkfifo(fifo_path)
    with pytest.raises(patcher.PatchError, match="not a regular file"):
        patcher.driver_archive_from_server_archive(fifo_path)

    # Bounded regular-file reader rejects oversized file.
    assert patcher._read_regular_file(real_file, max_bytes=3) == b"abc"
    with pytest.raises(patcher.PatchError, match="byte limit"):
        patcher._read_regular_file(real_file, max_bytes=2)


def test_write_atomic_refuses_swapped_temp_and_cleans_up_safely(tmp_path, monkeypatch):
    decoy = tmp_path / "decoy.txt"
    decoy.write_bytes(b"keep-me")
    out = tmp_path / "out.zip"
    real_lstat = os.lstat

    def _fake_lstat(name, *, dir_fd=None):
        st = real_lstat(name, dir_fd=dir_fd)
        if str(name).startswith(".out.zip."):
            return os.stat_result((stat.S_IFLNK | 0o777, st.st_ino + 1, st.st_dev, 1, 0, 0, 0, 0, 0, 0))
        return st

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    with pytest.raises(patcher.PatchError, match="changed identity"):
        patcher.write_atomic(out, b"payload")
    monkeypatch.setattr(os, "lstat", real_lstat)
    # Temp file remains because fake lstat claimed it was a symlink, and out was not created.
    assert not out.exists()
    leftovers = [p for p in tmp_path.iterdir() if p.name.startswith(".out.zip.")]
    assert len(leftovers) == 1
    assert leftovers[0].read_bytes() == b"payload"

    # Normal cleanup unlinks matching inode on write failure.
    leftovers[0].unlink()
    monkeypatch.setattr(patcher, "_write_all", lambda _fd, _data: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")))
    with pytest.raises(OSError) as full_err:
        patcher.write_atomic(out, b"payload")
    assert full_err.value.errno == errno.ENOSPC
    assert [p for p in tmp_path.iterdir() if p.name.startswith(".out.zip.")] == []


def test_macos_root_alias_helper_security_matrix(monkeypatch):
    def _run_case(
        part: str,
        *,
        alias_mode: int = stat.S_IFLNK | 0o777,
        alias_uid: int = 0,
        target: str | None = None,
        priv_mode: int = stat.S_IFDIR | 0o755,
        priv_uid: int = 0,
        dest_mode: int = stat.S_IFDIR | 0o755,
        dest_uid: int = 0,
    ) -> list[int]:
        opened_flags: list[int] = []
        fds = {10: "root", 11: "private", 12: "dest"}
        next_fd = [11]

        def fake_lstat(name, *, dir_fd=None):
            assert dir_fd == 10 and name == part
            return os.stat_result((alias_mode, 1, 1, 1, alias_uid, 0, 0, 0, 0, 0))

        def fake_readlink(name, *, dir_fd=None):
            assert dir_fd == 10 and name == part
            return f"private/{part}" if target is None else target

        def fake_open(name, flags, mode=0, *, dir_fd=None):
            assert flags & patcher._O_NOFOLLOW
            opened_flags.append(flags)
            if dir_fd == 10 and name == "private":
                return 11
            if dir_fd == 11 and name == part:
                next_fd[0] = 12
                return 12
            if dir_fd == 10 and name == part and not stat.S_ISLNK(alias_mode):
                return 12
            raise AssertionError(f"unexpected open({name!r}, dir_fd={dir_fd!r})")

        def fake_fstat(fd):
            if fds[fd] == "private":
                return os.stat_result((priv_mode, 2, 1, 1, priv_uid, 0, 0, 0, 0, 0))
            return os.stat_result((dest_mode, 3, 1, 1, dest_uid, 0, 0, 0, 0, 0))

        monkeypatch.setattr(os, "lstat", fake_lstat)
        monkeypatch.setattr(os, "readlink", fake_readlink)
        monkeypatch.setattr(os, "open", fake_open)
        monkeypatch.setattr(os, "fstat", fake_fstat)
        monkeypatch.setattr(os, "close", lambda _fd: None)
        res = patcher._open_macos_root_alias(10, part)
        assert res == 12
        return opened_flags

    # Valid root-owned symlinks.
    assert len(_run_case("var")) == 2
    assert len(_run_case("etc", target="/private/etc")) == 2
    assert len(_run_case("tmp", dest_mode=stat.S_IFDIR | 0o1777)) == 2
    assert len(_run_case("tmp", dest_mode=stat.S_IFDIR | 0o755)) == 2

    # Non-allowlisted alias, non-root symlink, bad target.
    with pytest.raises(OSError):
        _run_case("opt")
    with pytest.raises(OSError):
        _run_case("var", alias_uid=501)
    with pytest.raises(OSError):
        _run_case("var", target="/evil/var")
    # Unsafe /private.
    with pytest.raises(OSError):
        _run_case("var", priv_uid=501)
    with pytest.raises(OSError):
        _run_case("var", priv_mode=stat.S_IFDIR | 0o775)
    with pytest.raises(OSError):
        _run_case("var", priv_mode=stat.S_IFDIR | 0o1777)
    # Unsafe /private/var and /private/etc (sticky 0o1777 forbidden).
    with pytest.raises(OSError):
        _run_case("var", dest_mode=stat.S_IFDIR | 0o1777)
    with pytest.raises(OSError):
        _run_case("etc", dest_mode=stat.S_IFDIR | 0o1777)
    with pytest.raises(OSError):
        _run_case("etc", dest_uid=501)
    # Unsafe /private/tmp (non-sticky 0o777, 0o1775, non-root uid).
    with pytest.raises(OSError):
        _run_case("tmp", dest_mode=stat.S_IFDIR | 0o777)
    with pytest.raises(OSError):
        _run_case("tmp", dest_mode=stat.S_IFDIR | 0o1775)
    with pytest.raises(OSError):
        _run_case("tmp", dest_mode=stat.S_IFDIR | 0o1777, dest_uid=501)

    # Linux never invokes _open_macos_root_alias.
    monkeypatch.undo()
    monkeypatch.setattr(sys, "platform", "linux")
    called = []
    monkeypatch.setattr(patcher, "_open_macos_root_alias", lambda *_a: called.append(_a))
    with pytest.raises(FileNotFoundError):
        patcher._open_dir_nofollow(Path("/var/__nonexistent_stayturgid_probe__"), create=False)
    assert called == []


def test_sanitizer_46_secret_probes_and_idempotency():
    sec = _join("tok", "987", "zyx")
    exid = _join("EX", "ID1")
    pem_b = _join("-----", "BE", "GIN ", "PRIV", "ATE KEY", "-----")
    pem_e = _join("-----", "END ", "PRIV", "ATE KEY", "-----")
    pem_body = _join("KEY", "BODY", "01", "SAMPLE")
    br = _join("Bea", "rer ")
    bs = _join("Ba", "sic ")
    dg = _join("Dig", "est ")
    hk = _join("Ha", "wk ")
    aw = _join("AWS", "4-HMAC-", "SHA256 ")
    cr = _join("Cred", "ential=example/2026/us/s3/req")
    sg = _join("Sign", "ature=", sec)
    rsp = _join("resp", "onse=", sec)
    hdr_a = _join("Auth", "orization: ")
    hdr_p = _join("Proxy-", "Auth", "orization: ")

    probes: list[tuple[str, str]] = [
        (_join("https://", "usr", ":", sec, "@example.test/p"), sec),
        (_join("http://", "usr", ":", sec, "@example.com:8080/p"), sec),
        (_join("ftp://", "usr", ":", sec, "@example.test/f"), sec),
        (_join("ssh://", "usr", ":", sec, "@example.test:22/r"), sec),
        (_join("ws://", "usr", ":", sec, "@example.test/s"), sec),
        (_join("wss://", "usr", ":", sec, "@example.test/s"), sec),
        (_join("redis://", ":", sec, "@example.test:6379/0"), sec),
        (_join("postgres://", "usr", ":", sec, "@[::1]:5432/db"), sec),
        (_join("https://", "usr", "@example.test/p"), "usr@"),
        (_join("https://", "usr", ":", "a,b;c", sec, "@example.test/p"), sec),
        (
            _join("https://", "u1", ":", sec, "@a.test/p,https://", "u2", ":", sec, "@b.test/q"),
            sec,
        ),
        (
            _join("https://", "u1", ":", sec, "@a.test/p;https://", "u2", ":", sec, "@b.test/q"),
            sec,
        ),
        (
            _join("https://", "u1", ":", sec, "@a.test/p,go_https://", "u2", ":", sec, "@b.test/q"),
            sec,
        ),
        (_join("https://example.test/go_https://", "u", ":", sec, "@evil.test/x"), sec),
        (_join("https://example.test/r?x=https://", "u", ":", sec, "@evil.test/y"), sec),
        (_join("https://", "u", ":", sec, "@s/w@evil.test/p"), sec),
        (_join("https://", "u", ":", sec, "@s.test/w@evil.test/p"), sec),
        (_join("u:", sec, "@s/w@evil.test/p"), sec),
        (_join("u:", sec, "@s.test/w@evil.test/p"), sec),
        (_join("https://example.test/alice/", exid, "@evil.test"), exid),
        (_join("alice/", exid, "@evil.test"), exid),
        (_join("https://u:", sec, "/@"), sec),
        (_join("u:", sec, "/@"), sec),
        (_join("https://:", sec, "/@"), sec),
        (_join(":", sec, "/@"), sec),
        (_join("https://", "usr", ":/@example.test"), "usr"),
        (_join("usr", ":/@example.test"), "usr"),
        (_join("https://", "usr", "://@example.test"), "usr"),
        (_join("usr", "://@example.test"), "usr"),
        (_join("https://example.test/app;jsessionid=", sec, "/home"), sec),
        (_join("https://example.test/app;phpsessid=", sec, "?ok=1"), sec),
        (_join("/app;aspsessionidABCD=", sec, "/page"), sec),
        (_join("https://example.test/p?access%255Ftoken=", sec), sec),
        (_join("https://example.test/p?next=https%3A%2F%2Fu%3A", sec, "%40evil.test%2Fp"), sec),
        (_join("https://example.test/p?next=https%253A%252F%252Fu%253A", sec, "%2540evil.test%252Fp"), sec),
        (_join("next=https%3A%2F%2Fu%3A", sec, "%40evil.test"), sec),
        (_join("https://example.test/p?next=%2523access_token%253D", sec), sec),
        (_join("%2523access_token%253D", sec), sec),
        (_join("#access_token=", sec), sec),
        (_join(hdr_a, "x"), ": x"),
        (_join(hdr_a, "abc"), "abc"),
        (_join(hdr_a, br, sec), sec),
        (_join(hdr_p, bs, sec), sec),
        (_join('{"', _join("Auth", "orization"), '": "', br, sec, '", "ok": 1}'), sec),
        (_join(hdr_a, dg, 'user="a", ', rsp), sec),
        (_join(hdr_a, hk, 'id="1", mac="', sec, '"'), sec),
        (_join(hdr_a, aw, cr, ", SignedHeaders=host, ", sg), sec),
        (_join(pem_b, "\n", pem_body, "\n", pem_e, "\nafter"), pem_body),
        (_join("err ", pem_b, "tail_", sec), sec),
        (_join(hdr_a, '\\"', br, sec, '\\"'), sec),
        (_join('-H "', hdr_a, br, sec, '" https://example.test'), sec),
    ]
    assert len(probes) >= 46
    for raw, needle in probes:
        once = patcher._sanitize_text(raw)
        twice = patcher._sanitize_text(once)
        assert needle not in once, f"leaked {needle!r} in {once!r} from {raw!r}"
        assert twice == once, f"not idempotent: {once!r} vs {twice!r}"
        assert "]]" not in once, f"bracket doubling in {once!r}"


def test_sanitizer_protocol_relative_credential_urls_and_idempotency():
    sec = _join("tok", "987", "zyx")
    sec2 = _join("tok", "654", "wvu")
    probes: list[tuple[str, tuple[str, ...]]] = [
        (_join("https://a.example.test/r?x=//", "u", ":", sec, "@evil.example.test/p"), (sec,)),
        (_join("https://a.example.test/r?x=1&next=//", "u", ":", sec, "@evil.example.test/p&ok=1"), (sec,)),
        (_join("?next=//", "u", ":", sec, "@evil.example.test/p"), (sec,)),
        (_join("x=//", "u", ":", sec, "@evil.example.test/p"), (sec,)),
        (_join("x=//", "u", ":", sec, "@evil.example.test"), (sec,)),
        (_join("x=//", ":", sec, "@evil.example.test/p"), (sec,)),
        (_join("x=//", "alice", "@evil.example.test/p"), ("alice@",)),
        (_join("https://a.example.test/r?//", "u", ":", sec, "@evil.example.test/p"), (sec,)),
        (_join("https://a.example.test/r?//", "u", ":", sec, "@evil.example.test/p?a=1"), (sec,)),
        (_join("https://a.example.test/r?//", "u", "%3A", sec, "%40evil.example.test=1"), (sec,)),
        (
            _join(
                "https://a.example.test/r?x=//",
                "u",
                ":",
                sec,
                "@evil.example.test/p?",
                "tok",
                "en=",
                sec2,
                "&z=https://b.example.test",
            ),
            (sec, sec2),
        ),
        (_join("https://a.example.test/r?x=//", "u", ":", sec, "@s.test/w@evil.example.test/p"), (sec,)),
        (
            _join("https://a.example.test/r?x=https://b.example.test/r2?y=//", "u", ":", sec, "@evil.example.test/p"),
            (sec,),
        ),
        (_join("https://a.example.test/r#next=//", "u", ":", sec, "@evil.example.test/p"), (sec,)),
        (_join("https://a.example.test/app;x=//", "u", ":", sec, "@evil.example.test/p"), (sec,)),
        (_join("a=1;x=//", "u", ":", sec, "@evil.example.test/p"), (sec,)),
        (_join("x=//", "u", "%3A", sec, "%40evil.example.test%2Fp"), (sec,)),
    ]
    for raw, needles in probes:
        once = patcher._sanitize_text(raw)
        twice = patcher._sanitize_text(once)
        for needle in needles:
            assert needle not in once, f"leaked {needle!r} in {once!r} from {raw!r}"
        assert twice == once, f"not idempotent: {once!r} vs {twice!r}"
        assert "]]" not in once, f"bracket doubling in {once!r}"

    assert (
        patcher._sanitize_text(_join("https://a.example.test/r?x=//", "u", ":", sec, "@evil.example.test/p"))
        == "https://a.example.test/r?x=//[redacted]@evil.example.test/p"
    )
    assert (
        patcher._sanitize_text(
            _join("https://a.example.test/r?x=1&next=//", "u", ":", sec, "@evil.example.test/p&ok=1")
        )
        == "https://a.example.test/r?x=1&next=//[redacted]@evil.example.test/p&ok=1"
    )
    assert (
        patcher._sanitize_text(_join("x=//", "u", ":", sec, "@evil.example.test/p"))
        == "x=//[redacted]@evil.example.test/p"
    )
    preserved = "https://a.example.test/r?next=//[::1]:8080/@alice/repo"
    assert patcher._sanitize_text(preserved) == preserved


def test_sanitizer_22_ansi_and_control_probes():
    probes = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[1;33;44mhi\x1b[m", "hi"),
        ("\x1b[2Jclear", "clear"),
        ("\x1b[?25lhide", "hide"),
        ("\x1b[31", ""),
        ("\x1b[31;1", ""),
        ("\x1b[31\x18ok", "ok"),
        ("\x1b[31\x1aok", "ok"),
        ("\x1b[31\x1b[0mok", "ok"),
        ("\x9b31;1mc1\x9b0m", "c1"),
        ("\x9b31;1", ""),
        ("\x1b]0;title\x07after", "after"),
        ("\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("\x1b]0;line1\nline2\x9cok", "ok"),
        ("\x9d0;c1osc\x07done", "done"),
        ("\x1bPline1\nline2\x1b\\dcs", "dcs"),
        ("\x1bXline1\nline2\x1b\\sos", "sos"),
        ("\x1b^line1\nline2\x1b\\pm", "pm"),
        ("\x1b_line1\nline2\x1b\\apc", "apc"),
        ("\x1b/def", "/def"),
        ("\x1b(B\x1bM\x1bcok\x1b", "ok"),
        ("a\x00\x07\x08\x0b\x0c\x0d\x7f\x85\x9ab", "ab"),
    ]
    assert len(probes) == 22
    for raw, expected in probes:
        assert patcher._sanitize_text(raw) == expected


def test_sanitizer_7_preservation_probes():
    probes = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "https://[::1]:8080/@alice/repo?page=2&sort=asc#section-2",
    ]
    assert len(probes) == 7
    for text in probes:
        assert patcher._sanitize_text(text) == text


def test_sanitizer_strict_lf_splitting_and_main_sanitization(tmp_path, capsys):
    sec = _join("tok", "42", "xyz")
    # Vertical tab / Unicode LS must not break line-oriented auth header redaction.
    raw = _join("Auth", "orization: ", sec, "\u2028", "still_", sec, "\nnext_line")
    cleaned = patcher._sanitize_text(raw)
    assert sec not in cleaned
    assert cleaned.endswith("\nnext_line")

    driver = _driver_zip(_fake_dex(TEST_ORIGINAL))
    archive = _server_tarball(tmp_path / "srv.tar.gz", "server/lib/python3.12/site-packages/lamda/aab.zip", driver)
    bad_ver = _join("\x1b[31mhttps://u:", sec, "@evil.test/v\x1b[0m")
    with pytest.raises(SystemExit) as exit_info:
        patcher.main(["--archive", str(archive), "--version", bad_ver, "--output", str(tmp_path / "out.zip")])
    assert exit_info.value.code == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert sec not in err


def test_50k_linear_time_benchmarks():
    from collections.abc import Callable

    sec = _join("s", "99", "z")
    pem_b = _join("-----", "BE", "GIN ")
    pem_hdr = _join("-----", "BE", "GIN ", "BLK", "-----")
    pem_end = _join("-----", "END ", "BLK", "-----")
    hdr_a = _join("Auth", "orization: ", sec, "\n")
    hdr_p = _join("Proxy-", "Auth", "orization: ", sec, "\n")

    def _rep(unit: str, size: int = 50_000) -> str:
        return (unit * ((size // len(unit)) + 1))[:size]

    sanitize: Callable[[str], object] = patcher._sanitize_text
    match_drv: Callable[[str], object] = patcher.DRIVER_ARCHIVE_PATTERN.search
    cases: list[tuple[str, Callable[[str], object], str]] = [
        ("comma_urls", sanitize, _rep(_join("https://u:", sec, "@a.test,"))),
        ("semi_urls", sanitize, _rep(_join("https://u:", sec, "@a.test;"))),
        ("go_urls", sanitize, _rep(_join("go_https://u:", sec, "@a.test,"))),
        ("at_slash", sanitize, _rep("a@b.test/")),
        ("pct25", sanitize, _rep("%25")),
        ("q_a1_amp", sanitize, _rep("?a=1&")),
        ("pem_5950_begins", sanitize, pem_b * 5950),
        ("pem_open_body", sanitize, pem_hdr + "\n" + ("A" * 50_000)),
        ("pem_many_blocks", sanitize, _rep(pem_hdr + "\nBODY\n" + pem_end + "\n")),
        ("ansi_unterm_csi", sanitize, "\x1b[" + _rep("3;", 49_998)),
        ("ansi_unterm_osc", sanitize, "\x1b]0;" + _rep("a\n", 49_996)),
        ("ansi_esc_slash", sanitize, _rep("\x1b/def")),
        ("auth_lines", sanitize, _rep(hdr_a)),
        ("proxy_auth_lines", sanitize, _rep(hdr_p)),
        ("matrix_params", sanitize, _rep(_join("/p;jsessionid=", sec))),
        ("nested_bad_at", sanitize, _rep(_join("u:", sec, "@s.test/w@"))),
        ("nested_scheme", sanitize, _rep("https://")),
        ("driver_pattern", match_drv, _rep("/lib/python3.")),
    ]
    assert len(cases) == 18
    for name, fn, sample in cases:
        t0 = time.perf_counter()
        fn(sample)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"benchmark {name} took {elapsed:.4f}s (>= 0.1s)"
