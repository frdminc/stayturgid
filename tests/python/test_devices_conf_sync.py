import os
import stat
import sys
from pathlib import Path
from types import MappingProxyType

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))

from control.lib import devices_conf_sync as dcs

INV = {
    "_meta": {
        "hostvars": {
            "t2e": {
                "ansible_host": "100.1.1.1",
                "device_usb_serial": "T2",
                "device_lan_ip": "10.0.0.5",
                "device_label": "Titan 2",
            },
            "m11": {
                "ansible_host": "10.0.0.9",
                "device_usb_serial": "HA2",
                "device_label": "Lenovo Idea Tab 11 (TB336FU)",
            },
        }
    }
}


def test_render_row_matches_the_template_columns():
    row = dcs.render_row("m11", INV["_meta"]["hostvars"]["m11"])
    assert row == "m11 HA2 10.0.0.9 - Lenovo Idea Tab 11 (TB336FU) -"


def test_refuses_a_row_without_a_usb_serial(tmp_path):
    import pytest

    for serial in (None, "", "-", "  "):
        with pytest.raises(ValueError, match="nodrive has no device_usb_serial"):
            dcs.render_row("nodrive", {"ansible_host": "10.0.0.7", "device_usb_serial": serial})
    conf = tmp_path / "devices.conf"
    inv = {"_meta": {"hostvars": {"nodrive": {"ansible_host": "10.0.0.7"}}}}
    with pytest.raises(ValueError):
        dcs.ensure_aliases(inv, ["nodrive"], conf)
    assert not conf.exists()  # nothing half-written


def test_appends_only_missing_hosts_and_keeps_existing_rows(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("# header\nt2e T2 100.1.1.1 10.0.0.5 Titan 2 -\n", encoding="utf-8")
    assert dcs.ensure_aliases(INV, ["t2e", "m11"], conf) == ["m11"]
    lines = conf.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "# header"
    assert lines.count("t2e T2 100.1.1.1 10.0.0.5 Titan 2 -") == 1
    assert lines[-1].startswith("m11 HA2 ")
    assert dcs.ensure_aliases(INV, ["t2e", "m11"], conf) == []


def test_creates_the_file_when_absent(tmp_path):
    conf = tmp_path / "sub" / "devices.conf"
    assert dcs.ensure_aliases(INV, ["m11"], conf) == ["m11"]
    assert conf.read_text(encoding="utf-8").startswith("m11 HA2 ")


def test_render_row_appends_non_default_policy_flags():
    row = dcs.render_row(
        "fireos-device",
        {
            "ansible_host": "100.0.0.13",
            "device_usb_serial": "FIRE1",
            "device_label": "Fire Tablet",
            "device_alert_on_offline": True,
            "device_usb_heal": False,
        },
    )
    assert row == "fireos-device FIRE1 100.0.0.13 - Fire Tablet - alert_on_offline=true usb_heal=false"


def test_conf_path_handles_blank_nul_and_expanduser_error(monkeypatch):
    monkeypatch.delenv("STAYTURGID_DEVICES_CONF", raising=False)
    assert dcs.conf_path() == dcs.DEFAULT_PATH.expanduser()

    for blank in ("", "   ", "\t\n"):
        monkeypatch.setenv("STAYTURGID_DEVICES_CONF", blank)
        assert dcs.conf_path() == dcs.DEFAULT_PATH.expanduser()

    monkeypatch.setattr(dcs.os, "environ", {"STAYTURGID_DEVICES_CONF": "bad\x00devices.conf"})
    with pytest.raises(ValueError, match="NUL"):
        dcs.conf_path()
    monkeypatch.undo()

    monkeypatch.setenv("STAYTURGID_DEVICES_CONF", "~/devices.conf")

    def boom(self):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "expanduser", boom)
    with pytest.raises(ValueError, match="cannot expand"):
        dcs.conf_path()


def test_known_aliases_rejects_non_str():
    for bad in (None, 123, b"t2e T2 100.1.1.1", ["t2e T2 100.1.1.1"]):
        with pytest.raises(TypeError):
            dcs.known_aliases(bad)


def test_render_row_rejects_bad_host_and_hostvars():
    valid_vars = {"device_usb_serial": "S1", "ansible_host": "100.0.0.1"}
    for bad_host in (
        "",
        " ",
        " t2e",
        "t2e ",
        "t 2e",
        "t\t2e",
        "t\n2e",
        "t\r2e",
        "t\x002e",
        "t\x7f2e",
        "#comment",
        123,
        None,
    ):
        with pytest.raises(ValueError):
            dcs.render_row(bad_host, valid_vars)

    for bad_vars in (None, [], "not-a-mapping", 42):
        with pytest.raises(ValueError):
            dcs.render_row("t2e", bad_vars)


@pytest.mark.parametrize(
    "field",
    ["device_usb_serial", "ansible_host", "device_lan_ip", "device_phone_number"],
)
@pytest.mark.parametrize(
    "bad_value",
    [
        "a b",
        "a\tb",
        "a\nb",
        "a\rb",
        "a\u00a0b",
        "a\x00b",
        "a\x7fb",
        "a\n",
        "\ta",
        " \n ",
        True,
        False,
        {"k": "v"},
        MappingProxyType({"k": "v"}),
        ["x"],
        ("x",),
        {"x"},
        frozenset({"x"}),
        b"x",
        bytearray(b"x"),
        memoryview(b"x"),
    ],
)
def test_render_row_strict_fields_reject_whitespace_controls_and_non_scalars(field, bad_value):
    hostvars = {
        "device_usb_serial": "SER1",
        "ansible_host": "100.0.0.1",
        "device_lan_ip": "10.0.0.2",
        "device_phone_number": "5550100",
        "device_label": "Pixel 9",
    }
    hostvars[field] = bad_value
    with pytest.raises(ValueError):
        dcs.render_row("p9", hostvars)


def test_render_row_device_label_allows_ascii_spaces_and_blocks_injection():
    row = dcs.render_row(
        "tab",
        {
            "device_usb_serial": "TAB1",
            "ansible_host": "100.0.0.2",
            "device_label": "Galaxy Tab S9 Ultra",
        },
    )
    assert row == "tab TAB1 100.0.0.2 - Galaxy Tab S9 Ultra -"

    for bad_label in (
        "Fire\tTablet",
        "Fire\nTablet",
        "Fire\rTablet",
        "Fire\vTablet",
        "Fire\fTablet",
        "Fire\u00a0Tablet",
        "Fire\x00Tablet",
        "Fire\x7fTablet",
        "Fire Tablet usb_heal=false",
        "alert_on_offline=true",
        "Tablet custom_flag=1",
        True,
        False,
        ["Fire", "Tablet"],
        {"name": "Fire"},
        b"Fire Tablet",
    ):
        with pytest.raises(ValueError):
            dcs.render_row(
                "tab",
                {
                    "device_usb_serial": "TAB1",
                    "ansible_host": "100.0.0.2",
                    "device_label": bad_label,
                },
            )


def test_render_row_device_phone_number_blocks_flag_tokens():
    for phone in ("+15551234567", "-"):
        row = dcs.render_row(
            "tab",
            {
                "device_usb_serial": "TAB1",
                "ansible_host": "100.0.0.2",
                "device_label": "Galaxy Tab",
                "device_phone_number": phone,
            },
        )
        assert row == f"tab TAB1 100.0.0.2 - Galaxy Tab {phone}"

    for bad_phone in ("usb_heal=false", "alert_on_offline=true", "custom_flag=1"):
        with pytest.raises(ValueError, match="flag-like token"):
            dcs.render_row(
                "tab",
                {
                    "device_usb_serial": "TAB1",
                    "ansible_host": "100.0.0.2",
                    "device_label": "Galaxy Tab",
                    "device_phone_number": bad_phone,
                },
            )


def test_missing_rows_validates_inputs_and_deduplicates_preserving_order():
    for bad_hosts in ("m11", b"m11", bytearray(b"m11"), memoryview(b"m11"), 123, None):
        with pytest.raises(ValueError):
            dcs.missing_rows("", INV, bad_hosts)

    for bad_inv in (None, [], "inv", 7):
        with pytest.raises(ValueError):
            dcs.missing_rows("", bad_inv, ["m11"])

    for bad_meta in (None, [], "bad"):
        assert dcs.missing_rows("", {"_meta": bad_meta}, ["m11"]) == []

    for bad_hostvars in (None, [], "bad"):
        assert dcs.missing_rows("", {"_meta": {"hostvars": bad_hostvars}}, ["m11"]) == []

    with pytest.raises(ValueError):
        dcs.missing_rows("", INV, [123])

    with pytest.raises(ValueError):
        dcs.missing_rows("", {"_meta": {"hostvars": {"m11": "not-a-dict"}}}, ["m11"])

    with pytest.raises(TypeError):
        dcs.missing_rows(123, INV, ["m11"])

    rows = dcs.missing_rows("", INV, ["m11", "t2e", "m11", "t2e", "unknown"])
    assert [r.split()[0] for r in rows] == ["m11", "t2e"]


def test_ensure_aliases_rejects_invalid_and_nul_paths(tmp_path):
    class BytesPath:
        def __fspath__(self):
            return b"/nonexistent/devices.conf"

    for bad_path in (123, b"/nonexistent/devices.conf", BytesPath(), str(tmp_path / "a\x00b"), tmp_path / "a\x00b"):
        with pytest.raises(ValueError):
            dcs.ensure_aliases(INV, ["m11"], bad_path)


def test_ensure_aliases_rejects_non_regular_files(tmp_path):
    with pytest.raises(ValueError, match="not a regular file"):
        dcs.ensure_aliases(INV, ["m11"], tmp_path)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "devices.fifo"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="not a regular file"):
            dcs.ensure_aliases(INV, ["m11"], fifo)


def test_ensure_aliases_rejects_oversized_and_non_utf8_files(tmp_path):
    oversized = tmp_path / "big.conf"
    oversized.write_bytes(b"a" * (dcs._MAX_CONF_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        dcs.ensure_aliases(INV, ["m11"], oversized)

    bad_utf8 = tmp_path / "bad.conf"
    bad_utf8.write_bytes(b"\xff\xfe\n")
    with pytest.raises(UnicodeDecodeError):
        dcs.ensure_aliases(INV, ["m11"], bad_utf8)


def test_ensure_aliases_rejects_file_growing_past_limit_during_read(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_bytes(b"x" * 16)
    calls = {"n": 0}

    def fake_read(fd, size):
        calls["n"] += 1
        if calls["n"] == 1:
            return b"a" * (dcs._MAX_CONF_BYTES + 1)
        return b""

    monkeypatch.setattr(os, "read", fake_read)
    with pytest.raises(ValueError, match="exceeds"):
        dcs.ensure_aliases(INV, ["m11"], conf)


def test_ensure_aliases_sets_mode_0644_and_calls_fsync(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("# header\n", encoding="utf-8")
    os.chmod(conf, 0o600)

    fsync_calls = []
    real_fsync = os.fsync

    def spy_fsync(fd):
        fsync_calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", spy_fsync)
    assert dcs.ensure_aliases(INV, ["m11"], conf) == ["m11"]
    assert len(fsync_calls) == 1
    assert stat.S_IMODE(conf.stat().st_mode) == 0o644
    assert "m11 HA2 10.0.0.9 - Lenovo Idea Tab 11 (TB336FU) -" in conf.read_text(encoding="utf-8")


def test_ensure_aliases_does_not_mask_original_error_when_unlink_fails(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"

    def fail_replace(src, dst):
        raise RuntimeError("replace boom")

    def fail_unlink(path):
        raise OSError("unlink boom")

    monkeypatch.setattr(os, "replace", fail_replace)
    monkeypatch.setattr(os, "unlink", fail_unlink)
    with pytest.raises(RuntimeError, match="replace boom"):
        dcs.ensure_aliases(INV, ["m11"], conf)


def test_ensure_aliases_closes_fd_if_fdopen_fails(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    closed_fds = []
    real_close = os.close

    def fail_fdopen(fd, *args, **kwargs):
        raise RuntimeError("fdopen boom")

    def spy_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    monkeypatch.setattr(os, "fdopen", fail_fdopen)
    monkeypatch.setattr(os, "close", spy_close)
    with pytest.raises(RuntimeError, match="fdopen boom"):
        dcs.ensure_aliases(INV, ["m11"], conf)
    assert len(closed_fds) == 1
