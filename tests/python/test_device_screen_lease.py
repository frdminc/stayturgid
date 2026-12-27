"""Unit tests for DSCL v1 (control/lib/device_screen_lease.py)."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[2] / "control" / "lib"),
)
import device_screen_lease as dsl


@pytest.fixture()
def lease_dir(tmp_path, monkeypatch):
    root = tmp_path / "dsc"
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(root))
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    monkeypatch.delenv("DEVICE_SCREEN_CONTROL_FORCE", raising=False)
    monkeypatch.delenv("STAYTURGID_SCREEN_LEASE_FORCE", raising=False)
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_WAIT_SEC", "0")
    # Reset any cached state — module has none
    return root


def test_acquire_and_status(lease_dir):
    lease = dsl.acquire("stock-android-device", device_ids=["SERIAL1"], purpose="test", agent="unit")
    assert lease["schema"] == dsl.SCHEMA
    assert lease["holder"]["project"] == "stayturgid"
    assert dsl.is_active(lease)
    found = dsl.find_active_lease("stock-android-device")
    assert found is not None
    assert found["holder"]["agent"] == "unit"
    lines = dsl.status_lines("stock-android-device")
    assert any("HELD" in x for x in lines)
    assert dsl.release("stock-android-device")
    assert dsl.find_active_lease("stock-android-device") is None


def test_foreign_project_blocks(lease_dir, monkeypatch):
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "other-app")
    dsl.acquire("stock-android-device", purpose="theirs", agent="claude")
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    with pytest.raises(dsl.LeaseConflict) as ei:
        dsl.acquire("stock-android-device", purpose="ours")
    assert "other-app" in str(ei.value) or "project=other-app" in dsl.format_holder(ei.value.lease)


def test_same_project_renews(lease_dir):
    a = dsl.acquire("oneui-device", purpose="one", agent="a")
    sid = a["holder"]["session_id"]
    b = dsl.acquire("oneui-device", purpose="two", agent="b", session_id=sid)
    assert b["purpose"] == "two"
    assert dsl.find_active_lease("oneui-device")["holder"]["agent"] == "b"


def test_same_project_different_session_blocks(lease_dir, monkeypatch):
    """Peer stayturgid jobs (different process) must not silent-takeover (M2)."""
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_WAIT_SEC", "0")
    a = dsl.acquire("oneui-device", purpose="one", agent="a", session_id="sess-a")
    assert a["holder"]["session_id"] == "sess-a"
    holder_pid = a.get("holder", {}).get("pid") or os.getpid()
    # Same pytest process would match pid renew; simulate a peer process.
    monkeypatch.setattr(os, "getpid", lambda: int(holder_pid) + 9001)
    with pytest.raises(dsl.LeaseConflict):
        dsl.acquire("oneui-device", purpose="two", agent="b", session_id="sess-b")
    assert dsl.find_active_lease("oneui-device")["holder"]["session_id"] == "sess-a"


def test_heartbeat_extends(lease_dir):
    lease = dsl.acquire("fireos-device", ttl_sec=120)
    exp1 = lease["expires_at"]
    time.sleep(1.05)
    updated = dsl.heartbeat("fireos-device", ttl_sec=120)
    assert updated is not None
    assert updated["expires_at"] >= exp1


def test_heartbeat_refreshes_alias_files(lease_dir):
    """Multi-key leases must not leave stale expires_at on serial/IP aliases."""
    import json

    dsl.acquire("stock-android-device", device_ids=["USB123"], purpose="alias-hb", ttl_sec=120)
    primary = dsl.lease_path("stock-android-device")
    alias = dsl.lease_path("USB123")
    exp_before = json.loads(alias.read_text())["expires_at"]
    time.sleep(1.05)
    updated = dsl.heartbeat("stock-android-device", ttl_sec=120)
    assert updated is not None
    prim = json.loads(primary.read_text())
    als = json.loads(alias.read_text())
    assert prim["expires_at"] == als["expires_at"]
    assert als["expires_at"] >= exp_before
    assert als["expires_at"] == updated["expires_at"]


def test_match_by_serial_alias(lease_dir):
    dsl.acquire("stock-android-device", device_ids=["USB123", "10.0.0.1:5555"])
    assert dsl.find_active_lease("USB123") is not None
    assert dsl.find_active_lease("10.0.0.1:5555") is not None


def test_force_steals(lease_dir, monkeypatch):
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "other")
    dsl.acquire("stock-android-device")
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_FORCE", "1")
    lease = dsl.acquire("stock-android-device", purpose="steal")
    assert lease["holder"]["project"] == "stayturgid"


@pytest.mark.parametrize("home_val", [None, "", "   ", "relative/home", "/var/empty\x00x", "/var/empty\nx"])
def test_lease_root_rejects_invalid_home(monkeypatch, home_val):
    monkeypatch.delenv("DEVICE_SCREEN_CONTROL_DIR", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    if home_val is None:
        monkeypatch.delenv("HOME", raising=False)
    elif "\x00" in home_val:
        monkeypatch.setattr(os, "environ", {"HOME": home_val})
    else:
        monkeypatch.setenv("HOME", home_val)
    with pytest.raises(ValueError):
        dsl.lease_root()


def test_lease_root_tilde_guards(tmp_path, monkeypatch):
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))

    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", "~/dsc")
    assert dsl.lease_root() == tmp_path / "dsc"

    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", "~")
    assert dsl.lease_root() == tmp_path

    for bad in ("~//etc", "~user/dsc", "~user", "/ok\nx"):
        monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", bad)
        with pytest.raises(ValueError):
            dsl.lease_root()

    monkeypatch.setattr(os, "environ", {"DEVICE_SCREEN_CONTROL_DIR": "ok\x00dir", "HOME": str(tmp_path)})
    with pytest.raises(ValueError):
        dsl.lease_root()

    monkeypatch.undo()
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", "~/dsc")
    monkeypatch.delenv("HOME", raising=False)
    with pytest.raises(ValueError):
        dsl.lease_root()

    monkeypatch.delenv("DEVICE_SCREEN_CONTROL_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", "~//etc")
    with pytest.raises(ValueError):
        dsl.lease_root()

    monkeypatch.setenv("XDG_STATE_HOME", "xdg\nctrl")
    with pytest.raises(ValueError):
        dsl.lease_root()


@pytest.mark.parametrize(
    "bad_key",
    ["../x", "..", ".", "a/b", "a\\b", "a..b", "a\x00b", "a\nb", "", "   ", "...", "___", None, 123],
)
def test_device_key_rejects_traversal_and_invalid(bad_key):
    with pytest.raises(ValueError):
        dsl.device_key(bad_key)


def test_device_key_normalizes_valid_names():
    assert dsl.device_key("stock-android-device") == "stock-android-device"
    assert dsl.device_key("USB123") == "usb123"
    assert dsl.device_key("10.0.0.1:5555") == "10.0.0.1_5555"


@pytest.mark.parametrize(
    "bad_ts",
    [float("nan"), float("inf"), float("-inf"), True, False, 10**20, 10**400, "123"],
)
def test_iso_rejects_invalid_timestamps(bad_ts):
    with pytest.raises(ValueError):
        dsl._iso(bad_ts)


def test_parse_iso_guards_and_normalizes_naive():
    assert dsl._parse_iso("2026-01-02T03:04:05") == dsl._parse_iso("2026-01-02T03:04:05Z")
    assert dsl._parse_iso("2026-01-02T03:04:05z") == dsl._parse_iso("2026-01-02T03:04:05+00:00")
    for bad in ("", "   ", "2026-01-02T03:04:05\n", "not-a-date", "99999-01-01T00:00:00Z", None, True, 10**20):
        assert dsl._parse_iso(bad) is None


@pytest.mark.parametrize(
    "raw_wait",
    ["nan", "inf", "-inf", "-1", "1e999", str(10**20), "86401", "10\n", "abc", "   "],
)
def test_wait_sec_rejects_invalid_values(monkeypatch, raw_wait):
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_WAIT_SEC", raw_wait)
    assert dsl.wait_sec() == 0.0


def test_wait_sec_accepts_bounds(monkeypatch):
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_WAIT_SEC", "86400")
    assert dsl.wait_sec() == 86400.0
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_WAIT_SEC", "12.5")
    assert dsl.wait_sec() == 12.5


def test_read_json_rejects_symlink_fifo_oversized_and_bad_json(tmp_path):
    target = tmp_path / "real.json"
    target.write_text('{"ok": true}\n', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert dsl._read_json(link) is None

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert dsl._read_json(fifo) is None

    big = tmp_path / "big.json"
    big.write_bytes(b'{"a": "' + b"x" * dsl._MAX_LEASE_BYTES + b'"}')
    assert dsl._read_json(big) is None

    for name, payload in (
        ("dup.json", '{"a": 1, "a": 2}'),
        ("huge_float.json", '{"v": 1e999}'),
        ("nan.json", '{"v": NaN}'),
        ("inf.json", '{"v": Infinity}'),
        ("ninf.json", '{"v": -Infinity}'),
        ("list.json", "[1, 2, 3]"),
        ("str.json", '"hello"'),
        ("num.json", "42"),
        ("bool.json", "true"),
        ("null.json", "null"),
        ("deep.json", "[" * 2000 + "]" * 2000),
    ):
        p = tmp_path / name
        p.write_text(payload, encoding="utf-8")
        assert dsl._read_json(p) is None, name


def test_write_json_atomic_permissions_symlink_and_nan_guards(tmp_path):
    parent = tmp_path / "private_leases"
    out = parent / "dev.json"
    dsl._write_json_atomic(out, {"ok": True})
    assert (parent.stat().st_mode & 0o777) == 0o700
    assert (out.stat().st_mode & 0o777) == 0o600
    assert dsl._read_json(out) == {"ok": True}

    with pytest.raises(ValueError):
        dsl._write_json_atomic(parent / "nan.json", {"bad": float("nan")})
    assert not (parent / "nan.json").exists()

    with pytest.raises(ValueError):
        dsl._write_json_atomic(parent / "inf.json", {"bad": float("inf")})
    assert not (parent / "inf.json").exists()

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        dsl._write_json_atomic(sym_dir / "x.json", {"ok": True})

    real_file = parent / "target.json"
    real_file.write_text("{}\n", encoding="utf-8")
    sym_file = parent / "sym.json"
    sym_file.symlink_to(real_file)
    with pytest.raises(OSError):
        dsl._write_json_atomic(sym_file, {"ok": True})

    fifo = parent / "fifo.json"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        dsl._write_json_atomic(fifo, {"ok": True})


def test_lease_lock_refuses_symlinks_and_fifo_and_uses_nonblock(tmp_path, monkeypatch):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(real_dir)
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(sym_root))
    with pytest.raises(OSError):
        with dsl._lease_lock():
            pass

    sym_lock_root = tmp_path / "sym_lock_root"
    sym_lock_root.mkdir()
    target = tmp_path / "target.lock"
    target.write_text("", encoding="utf-8")
    (sym_lock_root / ".acquire.lock").symlink_to(target)
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(sym_lock_root))
    with pytest.raises(OSError):
        with dsl._lease_lock():
            pass

    fifo_root = tmp_path / "fifo_root"
    fifo_root.mkdir()
    os.mkfifo(fifo_root / ".acquire.lock")
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(fifo_root))
    with pytest.raises(OSError):
        with dsl._lease_lock():
            pass

    ok_root = tmp_path / "ok_root"
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(ok_root))
    seen_flags: list[int] = []
    real_open = os.open

    def spy_open(path, flags, mode=0o777, *args, **kwargs):
        seen_flags.append(flags)
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    with dsl._lease_lock():
        assert (ok_root.stat().st_mode & 0o777) == 0o700
        assert ((ok_root / ".acquire.lock").stat().st_mode & 0o777) == 0o600
    assert seen_flags
    required = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    assert (seen_flags[0] & required) == required


@pytest.mark.parametrize(
    "bad_ttl",
    [0, -1, 0.5, True, False, float("nan"), float("inf"), float("-inf"), 10**20, "60"],
)
def test_acquire_and_heartbeat_reject_invalid_ttl(lease_dir, bad_ttl):
    with pytest.raises(ValueError):
        dsl.acquire("stock-android-device", ttl_sec=bad_ttl)
    with pytest.raises(ValueError):
        dsl.heartbeat("stock-android-device", ttl_sec=bad_ttl)


@pytest.mark.parametrize(
    "bad_wait",
    [-1, True, False, float("nan"), float("inf"), float("-inf"), 10**20, 86401, "5"],
)
def test_acquire_rejects_invalid_wait(lease_dir, bad_wait):
    with pytest.raises(ValueError):
        dsl.acquire("stock-android-device", wait=bad_wait)


def test_is_active_guards_non_dict_and_non_finite():
    assert dsl.is_active(None) is False
    assert dsl.is_active("not-a-dict") is False
    assert dsl.is_active({"expires": True}, now=0.0) is False
    assert dsl.is_active({"expires": float("inf")}, now=0.0) is False
    assert dsl.is_active({"expires": 9999999999.0}, now=float("nan")) is False
    assert dsl.is_active({"expires": 9999999999.0}, now=float("-inf")) is False
    assert dsl.is_active({"expires": 9999999999.0}, now=True) is False


def test_format_holder_and_status_lines_sanitize_control_chars(lease_dir):
    assert dsl.format_holder("bad") == "project=? agent=?"
    hostile = {
        "device": "dev\x1b[31m\nfake",
        "holder": {"project": "proj\r\n", "agent": "ag\x00ent"},
        "purpose": "do\x1b[2Jstuff\tnow",
        "expires_at": "2099-01-01T00:00:00Z\n",
    }
    formatted = dsl.format_holder(hostile)
    assert not any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in formatted)
    assert dsl.format_holder({"holder": "not-a-dict"}) == "project=? agent=?"

    dsl._write_json_atomic(dsl.lease_path("ctrl-dev"), hostile)
    all_lines = dsl.status_lines()
    assert len(all_lines) == 1
    assert not any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in all_lines[0])

    one_lines = dsl.status_lines("bad\x1b[31m\ndev")
    assert len(one_lines) == 1
    assert "free" in one_lines[0]
    assert not any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in one_lines[0])


def test_acquire_and_release_guard_malformed_and_symlink_files(lease_dir, tmp_path):
    malformed = {
        "device": "malformed-dev",
        "project": "stayturgid",
        "holder": "not-a-dict",
        "expires_at": "2099-01-01T00:00:00Z",
    }
    dsl._write_json_atomic(dsl.lease_path("malformed-dev"), malformed)
    with pytest.raises(dsl.LeaseConflict):
        dsl.acquire("malformed-dev", session_id="other-session")

    target = tmp_path / "outside.json"
    target.write_text('{"device": "sym-dev", "project": "stayturgid"}\n', encoding="utf-8")
    sym_path = dsl.lease_path("sym-dev")
    sym_path.symlink_to(target)
    assert dsl.release("sym-dev") is False
    assert sym_path.is_symlink()

    corrupt_path = dsl.lease_path("corrupt-dev")
    corrupt_path.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
    assert dsl.release("corrupt-dev") is False
    assert corrupt_path.exists()
