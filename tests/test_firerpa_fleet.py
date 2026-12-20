from __future__ import annotations

import json
import subprocess
from unittest import mock

import pytest

from control.lib import firerpa_fleet
from control.lib.firerpa_fleet import _DEFAULT_CERT_PATH, _DEFAULT_PORT, _MAX_LOG_LEN, _as_bool, _log, get_fleet


def _fake_context() -> mock.Mock:
    ctx = mock.Mock()
    ctx.inventory_args.return_value = ["-i", "inventory.yml"]
    return ctx


def _patch_ansible_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(firerpa_fleet, "resolve_ansible_context", lambda _root: _fake_context())
    monkeypatch.setattr(firerpa_fleet, "resolved_env", lambda _root: {"ANSIBLE_CONFIG": "ansible.cfg"})


def _ok_result(stdout: str) -> mock.Mock:
    result = mock.Mock()
    result.returncode = 0
    result.stdout = stdout
    result.stderr = ""
    return result


def _captured_logs(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, str]]:
    records: list[tuple[int, str]] = []
    monkeypatch.setattr(firerpa_fleet, "log", lambda _name, level, msg: records.append((level, msg)))
    return records


def test_as_bool_handles_inventory_strings() -> None:
    assert _as_bool(True, False)
    assert _as_bool("yes", False)
    assert not _as_bool("false", True)
    assert _as_bool(None, True)
    assert _as_bool(1, False) is True
    assert _as_bool(0, True) is False
    assert _as_bool(2, True) is False
    assert _as_bool(10**5000, True) is False
    assert _as_bool({"a": 1}, True) is True
    assert _as_bool({"a": 1}, False) is False
    assert _as_bool(["yes"], False) is False
    assert _as_bool(("yes",), True) is True
    assert _as_bool({"yes"}, False) is False
    assert _as_bool(1.0, False) is False


def test_get_fleet_success(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ansible_context(monkeypatch)
    fake_inventory = {
        "stayturgid": {"hosts": ["s24", "p7a"]},
        "_meta": {
            "hostvars": {
                "s24": {
                    "ansible_host": "100.123.218.30",
                    "device_usb_serial": "RFCX219CHKA",
                    "firerpa_enabled": True,
                    "firerpa_runtime_status": "supported",
                    "firerpa_recovery_mode": "control-node-adb",
                    "firerpa_port": 65000,
                    "firerpa_certificate_device_path": "/data/local/tmp/firerpa/server/lamda.pem",
                },
                "p7a": {
                    "ansible_host": "100.65.230.108",
                    "firerpa_enabled": False,
                },
            }
        },
    }

    mock_result = _ok_result(json.dumps(fake_inventory))

    with mock.patch("subprocess.run", return_value=mock_result) as run_mock:
        fleet = get_fleet()

    assert len(fleet) == 2
    s24 = [t for t in fleet if t.alias == "s24"][0]
    p7a = [t for t in fleet if t.alias == "p7a"][0]

    assert s24.ip == "100.123.218.30"
    assert s24.usb_serial == "RFCX219CHKA"
    assert s24.enabled is True
    assert s24.runtime_status == "supported"
    assert s24.recovery_mode == "control-node-adb"
    assert s24.port == 65000
    assert s24.certificate_device_path == _DEFAULT_CERT_PATH

    assert p7a.ip == "100.65.230.108"
    assert p7a.enabled is False
    assert p7a.runtime_status == "supported"
    assert p7a.port == _DEFAULT_PORT

    _, kwargs = run_mock.call_args
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["capture_output"] is True
    assert kwargs["text"] is True
    assert kwargs["check"] is False
    assert kwargs["timeout"] == 30


def test_get_fleet_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)
    mock_result = mock.Mock()
    mock_result.returncode = 1
    mock_result.stderr = "Error"

    with mock.patch("subprocess.run", return_value=mock_result):
        fleet = get_fleet()

    assert fleet == []
    assert len(records) == 1
    assert "Error" in records[0][1]


@pytest.mark.parametrize("exc", [RuntimeError("boom"), OSError("missing"), ValueError("bad")])
def test_get_fleet_handles_context_resolution_errors(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    records = _captured_logs(monkeypatch)

    def _raise(_root: object) -> object:
        raise exc

    monkeypatch.setattr(firerpa_fleet, "resolve_ansible_context", _raise)
    assert get_fleet() == []
    assert len(records) == 1
    assert "Failed to resolve ansible context" in records[0][1]


@pytest.mark.parametrize("exc", [RuntimeError("env boom"), OSError("env missing"), ValueError("env bad")])
def test_get_fleet_handles_resolved_env_errors(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    records = _captured_logs(monkeypatch)
    monkeypatch.setattr(firerpa_fleet, "resolve_ansible_context", lambda _root: _fake_context())

    def _raise(_root: object) -> dict[str, str]:
        raise exc

    monkeypatch.setattr(firerpa_fleet, "resolved_env", _raise)
    assert get_fleet() == []
    assert len(records) == 1
    assert "Failed to resolve ansible context" in records[0][1]


@pytest.mark.parametrize("exc", [RuntimeError("args boom"), OSError("args missing"), ValueError("args bad")])
def test_get_fleet_handles_inventory_args_errors(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    records = _captured_logs(monkeypatch)
    ctx = _fake_context()
    ctx.inventory_args.side_effect = exc
    monkeypatch.setattr(firerpa_fleet, "resolve_ansible_context", lambda _root: ctx)
    monkeypatch.setattr(firerpa_fleet, "resolved_env", lambda _root: {"ANSIBLE_CONFIG": "ansible.cfg"})

    with mock.patch("subprocess.run") as run_mock:
        assert get_fleet() == []

    run_mock.assert_not_called()
    assert len(records) == 1
    assert "Failed to resolve ansible context" in records[0][1]


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd=["ansible-inventory"], timeout=30),
        OSError("not found"),
        ValueError("nul byte"),
    ],
)
def test_get_fleet_handles_subprocess_errors(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)

    with mock.patch("subprocess.run", side_effect=exc):
        assert get_fleet() == []

    assert len(records) == 1
    assert "Failed to resolve inventory" in records[0][1]


def test_get_fleet_rejects_non_str_and_oversized_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)

    with mock.patch("subprocess.run", return_value=_ok_result(b"{}")):  # type: ignore[arg-type]
        assert get_fleet() == []

    monkeypatch.setattr(firerpa_fleet, "_MAX_INVENTORY_BYTES", 64)
    with mock.patch("subprocess.run", return_value=_ok_result("a" * 65)):
        assert get_fleet() == []
    with mock.patch("subprocess.run", return_value=_ok_result("é" * 33)):
        assert get_fleet() == []

    assert len(records) == 3
    assert "not a string" in records[0][1]
    assert "exceeds 64 bytes" in records[1][1]
    assert "exceeds 64 bytes" in records[2][1]


@pytest.mark.parametrize(
    "stdout",
    [
        "{not json",
        "[]",
        "[" * 2000 + "]" * 2000,
        '{"stayturgid": {"hosts": ["s24"]}, "_meta": {"hostvars": {"s24": {"ansible_host": "100.1.1.1", "ansible_host": "100.9.9.9"}}}}',
        '{"stayturgid": {"hosts": []}, "stayturgid": {"hosts": ["s24"]}}',
        '{"stayturgid": {"hosts": ["s24"]}, "x": NaN}',
        '{"stayturgid": {"hosts": ["s24"]}, "x": Infinity}',
        '{"stayturgid": {"hosts": ["s24"]}, "x": -Infinity}',
    ],
)
def test_get_fleet_rejects_bad_json_payloads(monkeypatch: pytest.MonkeyPatch, stdout: str) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)

    with mock.patch("subprocess.run", return_value=_ok_result(stdout)):
        assert get_fleet() == []

    assert len(records) == 1
    assert "Failed to decode inventory JSON" in records[0][1]


@pytest.mark.parametrize(
    "payload",
    [
        {"stayturgid": None},
        {"stayturgid": "not-a-dict"},
        {"stayturgid": {"hosts": "not-a-list", "children": "not-a-list"}},
        {"stayturgid": {"hosts": ["s24"]}, "_meta": None},
        {"stayturgid": {"hosts": ["s24"]}, "_meta": {"hostvars": None}},
        {"stayturgid": {"hosts": ["s24"]}, "_meta": {"hostvars": {"s24": None}}},
        {"stayturgid": {"hosts": ["s24"]}, "_meta": {"hostvars": {"s24": "not-a-dict"}}},
    ],
)
def test_get_fleet_handles_malformed_inventory_shapes(
    monkeypatch: pytest.MonkeyPatch,
    payload: dict[str, object],
) -> None:
    _patch_ansible_context(monkeypatch)
    _captured_logs(monkeypatch)

    with mock.patch("subprocess.run", return_value=_ok_result(json.dumps(payload))):
        assert get_fleet() == []


def test_get_fleet_children_fallback_dedup_and_skips_invalid_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ansible_context(monkeypatch)
    _captured_logs(monkeypatch)
    payload = {
        "stayturgid": {
            "hosts": [],
            "children": [123, "missing_group", "bad_group", "bad_hosts", "group_a", "group_b"],
        },
        "bad_group": None,
        "bad_hosts": {"hosts": "not-a-list"},
        "group_a": {"hosts": ["s24", "p7a", 99]},
        "group_b": {"hosts": ["p7a", "hd8"]},
        "_meta": {
            "hostvars": {
                "s24": {"ansible_host": "100.1.1.1"},
                "p7a": {"ansible_host": "100.1.1.2"},
                "hd8": {"ansible_host": "100.1.1.3"},
            }
        },
    }

    with mock.patch("subprocess.run", return_value=_ok_result(json.dumps(payload))):
        fleet = get_fleet()

    assert [target.alias for target in fleet] == ["s24", "p7a", "hd8"]


def test_get_fleet_deduplicates_whitespace_aliases(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ansible_context(monkeypatch)
    _captured_logs(monkeypatch)
    payload = {
        "stayturgid": {"hosts": ["s24", " s24 "]},
        "_meta": {
            "hostvars": {
                "s24": {"ansible_host": "100.1.1.1"},
                " s24 ": {"ansible_host": "100.1.1.2"},
            }
        },
    }
    with mock.patch("subprocess.run", return_value=_ok_result(json.dumps(payload))):
        fleet = get_fleet()
    assert [(t.alias, t.ip) for t in fleet] == [("s24", "100.1.1.1")]

    fallback_payload = {
        "stayturgid": {"hosts": [" s24 ", "s24"]},
        "_meta": {"hostvars": {"s24": {"ansible_host": "100.1.1.1"}}},
    }
    with mock.patch("subprocess.run", return_value=_ok_result(json.dumps(fallback_payload))):
        fleet = get_fleet()
    assert [(t.alias, t.ip) for t in fleet] == [("s24", "100.1.1.1")]


def test_get_fleet_skips_invalid_aliases_and_keeps_valid_siblings(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)
    invalid_aliases: list[object] = [
        "-flag",
        "has space",
        "http://example.invalid",
        "bad\x00alias",
        "\x1fleading",
        "\nnewline",
        "ctrl\x85char",
        123,
    ]
    payload = {
        "stayturgid": {"hosts": [*invalid_aliases, "s24"]},
        "_meta": {"hostvars": {"s24": {"ansible_host": "100.1.1.1"}}},
    }

    with mock.patch("subprocess.run", return_value=_ok_result(json.dumps(payload))):
        fleet = get_fleet()

    assert [target.alias for target in fleet] == ["s24"]
    assert len(records) == len(invalid_aliases)


@pytest.mark.parametrize(
    "bad_ip",
    [
        True,
        12345,
        "-100.1.1.1",
        "http://100.1.1.1",
        "100.1.1.1\x00",
        "100.1.1.1 extra",
        "",
    ],
)
def test_get_fleet_skips_invalid_ip(monkeypatch: pytest.MonkeyPatch, bad_ip: object) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)
    payload = {
        "stayturgid": {"hosts": ["bad", "good"]},
        "_meta": {
            "hostvars": {
                "bad": {"ansible_host": bad_ip},
                "good": {"ansible_host": "100.2.2.2"},
            }
        },
    }

    with mock.patch("subprocess.run", return_value=_ok_result(json.dumps(payload))):
        fleet = get_fleet()

    assert [target.alias for target in fleet] == ["good"]
    assert any("invalid ansible_host" in msg for _lvl, msg in records)


@pytest.mark.parametrize("bad_port", [True, 0, 65536, "abc", 65000.5, "9" * 5000, "65000\n"])
def test_get_fleet_skips_invalid_port(monkeypatch: pytest.MonkeyPatch, bad_port: object) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)
    payload = {
        "stayturgid": {"hosts": ["bad", "str_port", "none_port"]},
        "_meta": {
            "hostvars": {
                "bad": {"ansible_host": "100.1.1.1", "firerpa_port": bad_port},
                "str_port": {"ansible_host": "100.1.1.2", "firerpa_port": "65001"},
                "none_port": {"ansible_host": "100.1.1.3", "firerpa_port": None},
            }
        },
    }

    with mock.patch("subprocess.run", return_value=_ok_result(json.dumps(payload))):
        fleet = get_fleet()

    assert [(t.alias, t.port) for t in fleet] == [("str_port", 65001), ("none_port", _DEFAULT_PORT)]
    assert any("invalid firerpa_port" in msg for _lvl, msg in records)


@pytest.mark.parametrize(
    "field,value",
    [
        ("device_usb_serial", "ABC\x00DEF"),
        ("device_usb_serial", 123),
        ("firerpa_runtime_status", "ok\x1b"),
        ("firerpa_runtime_status", ""),
        ("firerpa_runtime_status", 123),
        ("firerpa_recovery_mode", "bad\nmode"),
        ("firerpa_recovery_mode", "   "),
        ("firerpa_recovery_mode", ["none"]),
        ("firerpa_certificate_device_path", ""),
        ("firerpa_certificate_device_path", "/data/bad\x00.pem"),
        ("firerpa_certificate_device_path", 42),
    ],
)
def test_get_fleet_skips_invalid_text_fields(
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    value: object,
) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)
    payload = {
        "stayturgid": {"hosts": ["bad", "good"]},
        "_meta": {
            "hostvars": {
                "bad": {"ansible_host": "100.1.1.1", field: value},
                "good": {
                    "ansible_host": "100.1.1.2",
                    "device_usb_serial": "",
                    "firerpa_certificate_device_path": None,
                },
            }
        },
    }

    with mock.patch("subprocess.run", return_value=_ok_result(json.dumps(payload))):
        fleet = get_fleet()

    assert [t.alias for t in fleet] == ["good"]
    assert fleet[0].usb_serial == ""
    assert fleet[0].certificate_device_path == _DEFAULT_CERT_PATH
    assert any("invalid FIRERPA text field" in msg for _lvl, msg in records)


def test_log_and_stderr_sanitization(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ansible_context(monkeypatch)
    records = _captured_logs(monkeypatch)

    _log(4, "a\r\nb\tc\x00d\x1b[31m\x7f\x85\x9f" + "z" * 600)
    assert len(records) == 1
    sanitized = records[0][1]
    assert len(sanitized) == _MAX_LOG_LEN
    assert not any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in sanitized)
    assert sanitized.startswith("a  b cd[31mz")

    records.clear()
    mock_result = mock.Mock()
    mock_result.returncode = 1
    mock_result.stderr = "bad\r\nline\twith\x00nul\x1b[31m\x85tail"

    with mock.patch("subprocess.run", return_value=mock_result):
        assert get_fleet() == []

    assert len(records) == 1
    err_msg = records[0][1]
    assert not any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in err_msg)
    assert "bad  line withnul[31mtail" in err_msg
