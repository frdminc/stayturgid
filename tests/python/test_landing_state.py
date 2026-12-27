"""Tests for the landing catalog/runtime-state split."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.landing import discover, state


def test_first_use_migrates_legacy_observations(tmp_path, monkeypatch):
    catalog = tmp_path / "services.json"
    runtime = tmp_path / "config" / "services.json"
    catalog.write_text(
        json.dumps({"hidden": [], "services": [{"url": "http://example", "label": "Example", "group": "mac"}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(state, "CATALOG_FILE", catalog)
    monkeypatch.setattr(state, "STATE_FILE", runtime)

    migrated = state.load_state()

    assert migrated["services"][0]["url"] == "http://example"
    assert json.loads(runtime.read_text(encoding="utf-8")) == migrated
    assert json.loads(catalog.read_text(encoding="utf-8"))["services"][0].keys() == {"url", "label", "group"}


def test_discovery_writes_runtime_state_not_catalog(tmp_path, monkeypatch):
    catalog = tmp_path / "services.json"
    runtime = tmp_path / "config" / "services.json"
    catalog.write_text(
        json.dumps({"hidden": [], "services": [{"url": "http://example", "label": "Example", "group": "mac"}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(state, "CATALOG_FILE", catalog)
    monkeypatch.setattr(state, "STATE_FILE", runtime)
    monkeypatch.setattr(discover, "KNOWN_SERVICES", state.load_catalog()["services"])
    monkeypatch.setattr(discover, "_scan_localhost", lambda **_kwargs: [])
    monkeypatch.setattr(discover, "_http_probe", lambda _url, **_kwargs: 200)
    monkeypatch.setattr(discover, "_http_response", lambda _url, **_kwargs: (200, "application/json", "{}"))

    before = catalog.read_text(encoding="utf-8")
    result = discover.discover()

    assert result["services"][0]["status_code"] == 200
    assert catalog.read_text(encoding="utf-8") == before
    assert runtime.is_file()


def test_landing_template_has_healthy_degraded_and_unreachable_badges():
    template = (ROOT / "control" / "landing" / "templates" / "index.html").read_text(encoding="utf-8")
    assert "status-dot" in template
    assert "warning" in template
    assert "reachable but unhealthy" in template


def test_load_registered_ports_from_registry(tmp_path: Path) -> None:
    reg = tmp_path / "registry" / "ports.yml"
    reg.parent.mkdir(parents=True)
    reg.write_text(
        "hosts:\n"
        "  m1-air:\n"
        "    ports:\n"
        "      - {port: 8088, service: landing}\n"
        "      - {port: 8080, service: caddy-health}\n",
        encoding="utf-8",
    )
    ports = discover.load_registered_ports(reg)
    assert ports == {8088, 8080}


def test_scan_localhost_badges_unregistered(monkeypatch) -> None:
    """Registry drift: listeners not in registry get unregistered badge."""

    def fake_lsof(*_a, **_k):
        class R:
            stdout = (
                "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
                "Python  1 user 3u IPv4 0x1 0t0 TCP 127.0.0.1:9999 (LISTEN)\n"
                "Python  2 user 3u IPv4 0x2 0t0 TCP 127.0.0.1:8089 (LISTEN)\n"
            )

        return R()

    monkeypatch.setattr(discover.subprocess, "run", fake_lsof)
    monkeypatch.setattr(discover, "_http_probe", lambda _url, timeout=2.0: 200)
    found = discover._scan_localhost(registered_ports={8089})
    by_port = {s["url"]: s for s in found}
    # Both mocked listeners bind 127.0.0.1, so both correctly get the real
    # loopback URL (not the old "localhost" public-host fallback) -- see
    # test_landing_discover.py's loopback-detection tests for the behavior
    # this exercises.
    assert by_port["http://127.0.0.1:9999"].get("unregistered") is True
    assert by_port["http://127.0.0.1:9999"].get("loopback_only") is True
    assert "[unregistered]" in by_port["http://127.0.0.1:9999"]["label"]
    assert by_port["http://127.0.0.1:8089"].get("unregistered") is not True
    assert by_port["http://127.0.0.1:8089"].get("loopback_only") is True


def test_discover_prunes_unreachable_unregistered_ports(tmp_path, monkeypatch):
    catalog = tmp_path / "services.json"
    runtime = tmp_path / "config" / "services.json"
    catalog.write_text(
        json.dumps({"hidden": [], "services": [{"url": "http://localhost:8088", "label": "Static", "group": "mac"}]}),
        encoding="utf-8",
    )
    # Pre-populate state with a dead dynamic port (e.g. 52048) and a static port (8088)
    runtime.parent.mkdir(parents=True, exist_ok=True)
    runtime.write_text(
        json.dumps(
            {
                "hidden": [],
                "services": [
                    {"url": "http://localhost:8088", "label": "Static", "group": "mac", "reachable": True},
                    {
                        "url": "http://localhost:52048",
                        "label": "Port 52048 [unregistered]",
                        "group": "mac",
                        "unregistered": True,
                        "reachable": False,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(state, "CATALOG_FILE", catalog)
    monkeypatch.setattr(state, "STATE_FILE", runtime)
    monkeypatch.setattr(discover, "KNOWN_SERVICES", state.load_catalog()["services"])
    monkeypatch.setattr(discover, "_scan_localhost", lambda **_kwargs: [])
    # Probe fails for all ports
    monkeypatch.setattr(discover, "_http_probe", lambda _url, **_kwargs: None)
    monkeypatch.setattr(discover, "_tcp_probe", lambda _h, _p: False)
    monkeypatch.setattr(discover, "_site_caddy_public_hostname", lambda _site_dir: None)

    res = discover.discover()
    urls = {s["url"] for s in res["services"]}

    # Static service remains (with reachable=False), dead unregistered dynamic port is pruned
    assert "http://localhost:8088" in urls
    assert "http://localhost:52048" not in urls


def test_filter_example_devices_suppressed_when_actual_devices_present() -> None:
    services = [
        {"group": "devices", "label": "oneui-device FIRERPA"},
        {"group": "devices", "label": "stock-android-device FIRERPA"},
        {"group": "devices", "label": "fireos-device FIRERPA"},
        {"group": "devices", "label": "s24 FIRERPA"},
        {"group": "devices", "label": "hd8 FIRERPA"},
    ]
    filtered = state.filter_example_devices(services)
    labels = {s["label"] for s in filtered}
    assert labels == {"s24 FIRERPA", "hd8 FIRERPA"}


def test_filter_example_devices_kept_when_no_actual_devices() -> None:
    services = [
        {"group": "devices", "label": "oneui-device FIRERPA"},
        {"group": "devices", "label": "stock-android-device FIRERPA"},
        {"group": "devices", "label": "fireos-device FIRERPA"},
    ]
    filtered = state.filter_example_devices(services)
    labels = {s["label"] for s in filtered}
    assert labels == {"oneui-device FIRERPA", "stock-android-device FIRERPA", "fireos-device FIRERPA"}


# ---------------------------------------------------------------------------
# _known_android_devices() -- registry-driven replacement for the previously
# hardcoded KNOWN_ANDROID_DEVICES = {"hd8", "p7a", "s24"} literal (2026-08-03
# cleanup: that hardcoded fleet-alias set is this operator's own device
# names, not portable to a different site/operator using this same shared
# dashboard code).
# ---------------------------------------------------------------------------


def test_known_android_devices_derives_from_inventory(monkeypatch) -> None:
    state._known_android_devices.cache_clear()
    monkeypatch.setattr("control.lib.fleet_targets.inventory_list", lambda repo_root, timeout=None: {"fake": "data"})
    monkeypatch.setattr(
        "control.lib.fleet_targets.parse_inventory_hosts", lambda data, group="stayturgid": ["alpha", "beta"]
    )

    assert state._known_android_devices() == frozenset({"alpha", "beta"})
    state._known_android_devices.cache_clear()


def test_known_android_devices_falls_back_on_inventory_error(monkeypatch) -> None:
    from control.lib.ansible_context import AnsibleConfigError

    state._known_android_devices.cache_clear()

    def raise_error(repo_root, timeout=None):
        raise AnsibleConfigError("no site configured")

    monkeypatch.setattr("control.lib.fleet_targets.inventory_list", raise_error)

    assert state._known_android_devices() == state._KNOWN_ANDROID_DEVICES_FALLBACK
    state._known_android_devices.cache_clear()


def test_known_android_devices_falls_back_on_empty_inventory(monkeypatch) -> None:
    state._known_android_devices.cache_clear()
    monkeypatch.setattr("control.lib.fleet_targets.inventory_list", lambda repo_root, timeout=None: {"fake": "data"})
    monkeypatch.setattr("control.lib.fleet_targets.parse_inventory_hosts", lambda data, group="stayturgid": [])

    assert state._known_android_devices() == state._KNOWN_ANDROID_DEVICES_FALLBACK
    state._known_android_devices.cache_clear()


def test_get_os_category_matches_inventory_derived_alias(monkeypatch) -> None:
    """A service with group set directly to a real inventory device alias
    (a per-device dashboard entry) is classified Android -- driven by live
    inventory, not a hardcoded literal."""
    state._known_android_devices.cache_clear()
    monkeypatch.setattr("control.lib.fleet_targets.inventory_list", lambda repo_root, timeout=None: {"fake": "data"})
    monkeypatch.setattr(
        "control.lib.fleet_targets.parse_inventory_hosts", lambda data, group="stayturgid": ["some-new-device"]
    )

    assert state.get_os_category({"group": "some-new-device"}) == "Android"
    assert state.get_os_category({"group": "unrelated-alias"}) == "Other"
    state._known_android_devices.cache_clear()


# ---------------------------------------------------------------------------
# Hardening tests: env/path validation, symlink-safe dir_fd I/O, strict JSON,
# atomic writes, inventory subprocess guards, sorting & shape guards.
# ---------------------------------------------------------------------------


def _load_fresh_state_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("landing_state_fresh_test", ROOT / "control" / "landing" / "state.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_import_safe_when_home_unset_or_malformed(monkeypatch) -> None:
    import os

    import pytest

    monkeypatch.delenv("STAYTURGID_LANDING_STATE", raising=False)
    for bad_home in (
        "",
        "relative/dir",
        "/cfg/../escape",
        "/cfg\nbad",
        "/cfg\x00bad",
        "/cfg/\u202ebad",
        "/cfg/\u200bbad",
        "/cfg/\u2028bad",
        "/cfg/\u2029bad",
        "/",
        " /cfg ",
    ):
        with monkeypatch.context() as mp:
            if "\x00" in bad_home:
                fake_env = dict(os.environ)
                fake_env["HOME"] = bad_home
                mp.setattr(os, "environ", fake_env)
            else:
                mp.setenv("HOME", bad_home)
            fresh = _load_fresh_state_module()
            assert fresh.STATE_FILE is None
            if "\x00" in bad_home:
                fake_env = dict(os.environ)
                fake_env["HOME"] = bad_home
                mp.setattr(fresh.os, "environ", fake_env)
            with pytest.raises(ValueError):
                fresh.load_state()
            with pytest.raises(ValueError):
                fresh.write_state({"services": [], "hidden": []})


def test_absent_home_uses_validated_path_home_fallback(tmp_path: Path, monkeypatch) -> None:
    import pytest

    monkeypatch.delenv("STAYTURGID_LANDING_STATE", raising=False)
    monkeypatch.delenv("HOME", raising=False)
    fake_home = tmp_path / "fallback-home"
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: fake_home))

    fresh = _load_fresh_state_module()
    expected = fake_home / ".config" / "stayturgid" / "landing" / "services.json"
    assert fresh.STATE_FILE == expected
    fresh.write_state({"services": [], "hidden": []})
    assert expected.is_file()

    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: Path("relative-home")))
    with pytest.raises(ValueError):
        fresh.load_state()

    def _boom(_cls):
        raise RuntimeError("no passwd entry")

    monkeypatch.setattr(Path, "home", classmethod(_boom))
    with pytest.raises(ValueError):
        fresh.write_state({"services": [], "hidden": []})


def test_stayturgid_landing_state_env_validation(tmp_path: Path, monkeypatch) -> None:
    import os

    import pytest

    valid_override = tmp_path / "override" / "state.json"
    monkeypatch.setenv("HOME", "not-absolute")
    monkeypatch.setenv("STAYTURGID_LANDING_STATE", str(valid_override))
    fresh = _load_fresh_state_module()
    assert fresh.STATE_FILE == valid_override
    fresh.write_state({"services": [{"label": "ok"}], "hidden": []})
    assert fresh.load_state() == {"services": [{"label": "ok"}], "hidden": []}

    monkeypatch.setenv("HOME", str(tmp_path))
    for bad in (
        "",
        "rel/state.json",
        "/cfg/../state.json",
        "/cfg/state.json/",
        "/",
        "/cfg/\x00state.json",
        "/cfg/\n",
        "/cfg/\u202estate.json",
        "/cfg/\u200bstate.json",
        "/cfg/\u2028state.json",
        "/cfg/\u2029state.json",
    ):
        with monkeypatch.context() as mp:
            if "\x00" in bad:
                fake_env = dict(os.environ)
                fake_env["STAYTURGID_LANDING_STATE"] = bad
                mp.setattr(fresh.os, "environ", fake_env)
            else:
                mp.setenv("STAYTURGID_LANDING_STATE", bad)
            with pytest.raises(ValueError):
                fresh.load_state()
            with pytest.raises(ValueError):
                fresh.write_state({"services": [], "hidden": []})


def test_monkeypatched_unsafe_state_and_catalog_paths_fail_closed(monkeypatch) -> None:
    import pytest

    for bad_path in (None, Path("relative/services.json"), Path("/cfg/../services.json"), Path("/")):
        monkeypatch.setattr(state, "STATE_FILE", bad_path)
        with pytest.raises(ValueError):
            state.load_state()
        with pytest.raises(ValueError):
            state.write_state({"services": [], "hidden": []})

    monkeypatch.setattr(state, "CATALOG_FILE", Path("relative/services.json"))
    with pytest.raises(ValueError):
        state.load_catalog()


def test_read_rejects_symlinks_nonregular_oversized_and_bad_utf8(tmp_path: Path) -> None:
    import os

    target = tmp_path / "real.json"
    target.write_text('{"ok": true}', encoding="utf-8")

    # Leaf symlink
    leaf_link = tmp_path / "link.json"
    leaf_link.symlink_to(target)
    assert state._read(leaf_link) is None

    # Parent symlink
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    nested_real = real_dir / "services.json"
    nested_real.write_text('{"ok": true}', encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    assert state._read(link_dir / "services.json") is None

    # Directory passed directly
    assert state._read(real_dir) is None

    # FIFO must return None without blocking
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert state._read(fifo) is None

    # Oversized file (> 4 MiB)
    big = tmp_path / "big.json"
    big.write_bytes(b'{"a": "' + (b"x" * (state._MAX_STATE_BYTES + 16)) + b'"}')
    assert state._read(big) is None

    # NUL byte
    nul = tmp_path / "nul.json"
    nul.write_bytes(b'{"a": 1}\x00')
    assert state._read(nul) is None

    # Invalid UTF-8 and CESU-8 lone surrogate bytes
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b'{"a": "\xff"}')
    assert state._read(bad_utf8) is None
    cesu8 = tmp_path / "cesu8.json"
    cesu8.write_bytes(b'{"a": "\xed\xa0\x80"}')
    assert state._read(cesu8) is None


def test_read_strict_json_rejects_malicious_payloads(tmp_path: Path, monkeypatch) -> None:
    import pytest

    bad_payloads = [
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e500}',
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        "[" * 80 + "]" * 80,
        '{"a":' * 80 + "1" + "}" * 80,
        '{"a": "\\ud800"}',
        '{"a": "\\udc00"}',
        '{"a": "\\udc00\\ud800"}',
        '{"\\ud800": 1}',
        '{"n": ' + ("9" * 5000) + "}",
        '{"n": 1.' + ("0" * 1200) + "}",
        "[]",
        '"hello"',
        "123",
        "null",
        "true",
    ]
    for idx, payload in enumerate(bad_payloads):
        p = tmp_path / f"bad_{idx}.json"
        p.write_text(payload, encoding="utf-8")
        assert state._read(p) is None, f"Payload should be rejected: {payload[:40]!r}"

    # Valid UTF-16 surrogate pair is allowed and decoded cleanly.
    emoji_file = tmp_path / "emoji.json"
    emoji_file.write_text('{"emoji": "\\ud83d\\ude00"}', encoding="utf-8")
    assert state._read(emoji_file) == {"emoji": "\U0001f600"}

    # Raw lone surrogate rejected before json.loads
    with pytest.raises(ValueError):
        state._strict_json_loads('{"a": "\ud800"}')

    # Pre-parse node cap, depth cap, and huge numbers reject BEFORE json.loads runs
    def _must_not_call_loads(*_args, **_kwargs):
        raise AssertionError("json.loads must not be called")

    with monkeypatch.context() as mp:
        mp.setattr(state.json, "loads", _must_not_call_loads)
        for pre_bad in (
            "[" + "[]," * 100_005 + "[]]",
            "{" + '"k":1,' * 50_005 + '"z":1}',
            "[" * 80 + "]" * 80,
            '{"n": ' + ("9" * 5000) + "}",
            '{"n": 1.' + ("0" * 1200) + "}",
        ):
            with pytest.raises(ValueError):
                state._strict_json_loads(pre_bad)

    # Strings containing container tokens and escaped quotes/backslashes count accurately
    quoted_noise = '{"s": "' + "[]," * 100_005 + '", "k\\\\": "x\\"y"}'
    parsed_noise = state._strict_json_loads(quoted_noise)
    assert parsed_noise["k\\"] == 'x"y'

    # Object keys are excluded from node count (1 root dict + 3 values == 4 nodes)
    monkeypatch.setattr(state, "_MAX_JSON_NODES", 4)
    assert state._strict_json_loads('{"a": "x", "b": "y", "c": "z"}') == {"a": "x", "b": "y", "c": "z"}
    with pytest.raises(ValueError):
        state._strict_json_loads('{"a": "x", "b": "y", "c": "z", "d": "w"}')

    # Node count cap via _read
    monkeypatch.setattr(state, "_MAX_JSON_NODES", 10)
    many = tmp_path / "many.json"
    many.write_text('{"items": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]}', encoding="utf-8")
    assert state._read(many) is None

    # RecursionError inside json.loads returns None
    def _recurse(*_args, **_kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(state.json, "loads", _recurse)
    good = tmp_path / "good.json"
    good.write_text('{"ok": true}', encoding="utf-8")
    assert state._read(good) is None


def test_darwin_root_symlink_exception(monkeypatch) -> None:
    import errno
    import os
    import stat as stat_mod
    from types import SimpleNamespace

    import pytest

    def _make_open(root_uid: int = 0, private_uid: int = 0, var_uid: int = 0):
        def fake_open(path, flags, mode=0o777, dir_fd=None):
            if path == os.sep and dir_fd is None:
                return 10010
            if path == "var" and dir_fd == 10010:
                raise OSError(errno.ELOOP, "symlink")
            if path == "private" and dir_fd == 10010:
                return 10020
            if path == "var" and dir_fd == 10020:
                return 10030
            if path == "folders" and dir_fd == 10030:
                return 10040
            raise AssertionError(f"unexpected open({path!r}, dir_fd={dir_fd!r})")

        def fake_fstat(fd):
            if fd == 10020:
                return SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=private_uid)
            if fd in (10030, 10040):
                return SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=var_uid)
            return SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=root_uid)

        return fake_open, fake_fstat

    with monkeypatch.context() as mp:
        mp.setattr(state.os, "close", lambda _fd: None)

        # Allowed on darwin with uid-0 symlink and uid-0 private/var directories
        fake_open, fake_fstat = _make_open(0, 0, 0)
        mp.setattr(state.sys, "platform", "darwin")
        mp.setattr(state.os, "open", fake_open)
        mp.setattr(state.os, "fstat", fake_fstat)
        mp.setattr(
            state.os, "lstat", lambda path, dir_fd=None: SimpleNamespace(st_mode=stat_mod.S_IFLNK | 0o777, st_uid=0)
        )
        mp.setattr(state.os, "readlink", lambda path, dir_fd=None: "private/var")
        assert state._open_parent_dir_fd(Path("/var/folders")) == 10040

        mp.setattr(state.os, "readlink", lambda path, dir_fd=None: "/private/var")
        assert state._open_parent_dir_fd(Path("/var/folders")) == 10040

        # Rejected on non-darwin
        mp.setattr(state.sys, "platform", "linux")
        with pytest.raises(OSError) as exc_info:
            state._open_parent_dir_fd(Path("/var/folders"))
        assert exc_info.value.errno == errno.ELOOP

        # Rejected on darwin when symlink uid != 0
        mp.setattr(state.sys, "platform", "darwin")
        mp.setattr(
            state.os, "lstat", lambda path, dir_fd=None: SimpleNamespace(st_mode=stat_mod.S_IFLNK | 0o777, st_uid=501)
        )
        with pytest.raises(OSError) as exc_info:
            state._open_parent_dir_fd(Path("/var/folders"))
        assert exc_info.value.errno == errno.ELOOP

        # Rejected on darwin when target does not match private/var or /private/var
        mp.setattr(
            state.os, "lstat", lambda path, dir_fd=None: SimpleNamespace(st_mode=stat_mod.S_IFLNK | 0o777, st_uid=0)
        )
        for bad_target in ("private/other", "/private/other"):
            mp.setattr(state.os, "readlink", lambda path, dir_fd=None, _t=bad_target: _t)
            with pytest.raises(OSError) as exc_info:
                state._open_parent_dir_fd(Path("/var/folders"))
            assert exc_info.value.errno == errno.ELOOP

        # Rejected on darwin when private directory is not owned by uid 0
        fake_open_bad, fake_fstat_bad = _make_open(0, 501, 0)
        mp.setattr(state.os, "open", fake_open_bad)
        mp.setattr(state.os, "fstat", fake_fstat_bad)
        mp.setattr(state.os, "readlink", lambda path, dir_fd=None: "private/var")
        with pytest.raises(OSError) as exc_info:
            state._open_parent_dir_fd(Path("/var/folders"))
        assert exc_info.value.errno == errno.ELOOP


def test_write_state_pre_disk_validation(tmp_path: Path, monkeypatch) -> None:
    from typing import Any

    import pytest

    class _SubDict(dict):
        pass

    class _SubList(list):
        pass

    class _SubStr(str):
        pass

    class _SubInt(int):
        pass

    class _SubFloat(float):
        pass

    target = tmp_path / "never-created" / "services.json"
    monkeypatch.setattr(state, "STATE_FILE", target)

    cyclic: dict[str, object] = {}
    cyclic["self"] = cyclic

    bad_inputs: list[Any] = [
        {"x": float("nan")},
        {"x": float("inf")},
        {"x": float("-inf")},
        {"x": "\ud800"},
        {"\udc00": "x"},
        {"x": 10**5000},
        cyclic,
        {1: "non-str-key"},
        {_SubStr("k"): "subclass-key"},
        _SubDict({"k": "v"}),
        ["not-a-dict"],
    ]
    for bad in bad_inputs:
        with pytest.raises(ValueError):
            state.write_state(bad)
        assert not target.parent.exists()

    for bad_typed in (
        {"x": {1, 2}},
        {"x": (1, 2)},
        {"x": _SubDict({"k": "v"})},
        {"x": _SubList([1])},
        {"x": _SubStr("s")},
        {"x": _SubInt(1)},
        {"x": _SubFloat(1.5)},
    ):
        with pytest.raises(TypeError):
            state.write_state(bad_typed)
        assert not target.parent.exists()

    monkeypatch.setattr(state, "_MAX_STATE_BYTES", 16)
    with pytest.raises(ValueError):
        state.write_state({"services": [{"label": "too large for cap"}]})
    assert not target.parent.exists()


def test_write_state_modes_symlinks_short_writes_and_cleanup(tmp_path: Path, monkeypatch) -> None:
    import errno
    import os
    import stat as stat_mod

    import pytest

    # Creates missing nested directories with 0o700 and file with 0o600
    pre_existing = tmp_path / "existing"
    pre_existing.mkdir(mode=0o755)
    os.chmod(pre_existing, 0o755)
    nested_dir = pre_existing / "sub" / "landing"
    target = nested_dir / "services.json"
    monkeypatch.setattr(state, "STATE_FILE", target)

    real_mkdir = os.mkdir
    real_fsync = os.fsync
    init_events: list[str] = []

    def track_mkdir(path, mode=0o777, *, dir_fd=None):
        init_events.append(f"mkdir:{path}")
        return real_mkdir(path, mode=mode, dir_fd=dir_fd)

    def track_init_fsync(fd):
        init_events.append("fsync")
        return real_fsync(fd)

    with monkeypatch.context() as mp:
        mp.setattr(state.os, "mkdir", track_mkdir)
        mp.setattr(state.os, "fsync", track_init_fsync)
        state.write_state({"services": [{"label": "ok"}], "hidden": []})
    assert init_events == ["mkdir:sub", "fsync", "mkdir:landing", "fsync", "fsync", "fsync"]
    assert stat_mod.S_IMODE(pre_existing.stat().st_mode) == 0o755
    assert stat_mod.S_IMODE((pre_existing / "sub").stat().st_mode) == 0o700
    assert stat_mod.S_IMODE(nested_dir.stat().st_mode) == 0o700
    assert stat_mod.S_IMODE(target.stat().st_mode) == 0o600
    assert list(nested_dir.iterdir()) == [target]

    # Refuses symlink leaf without touching victim
    victim = tmp_path / "victim.json"
    victim.write_text("KEEP", encoding="utf-8")
    link_target = tmp_path / "symlink.json"
    link_target.symlink_to(victim)
    monkeypatch.setattr(state, "STATE_FILE", link_target)
    with pytest.raises(OSError) as exc_info:
        state.write_state({"services": []})
    assert exc_info.value.errno == errno.ELOOP
    assert victim.read_text(encoding="utf-8") == "KEEP"

    # Refuses symlink parent directory (O_DIRECTORY | O_NOFOLLOW raises ELOOP or ENOTDIR)
    real_dir = tmp_path / "real_out"
    real_dir.mkdir()
    dir_link = tmp_path / "dir_link"
    dir_link.symlink_to(real_dir)
    monkeypatch.setattr(state, "STATE_FILE", dir_link / "services.json")
    with pytest.raises(OSError) as exc_info:
        state.write_state({"services": []})
    assert exc_info.value.errno in (errno.ELOOP, errno.ENOTDIR)
    assert list(real_dir.iterdir()) == []

    # Refuses directory and FIFO targets
    dir_target = tmp_path / "is_dir"
    dir_target.mkdir()
    monkeypatch.setattr(state, "STATE_FILE", dir_target)
    with pytest.raises(OSError) as exc_info:
        state.write_state({"services": []})
    assert exc_info.value.errno == errno.EISDIR

    fifo_target = tmp_path / "is_fifo"
    os.mkfifo(fifo_target)
    monkeypatch.setattr(state, "STATE_FILE", fifo_target)
    with pytest.raises(OSError) as exc_info:
        state.write_state({"services": []})
    assert exc_info.value.errno == errno.EINVAL

    # Handles short writes, calls fchmod/fsync(fd)/replace(dir_fd)/fsync(dir_fd)
    monkeypatch.setattr(state, "STATE_FILE", target)
    real_write = os.write
    real_fsync = os.fsync
    real_fchmod = os.fchmod
    real_replace = os.replace
    events: list[str] = []

    def short_write(fd, data):
        chunk = data[:7]
        return real_write(fd, chunk)

    def track_fchmod(fd, mode):
        events.append(f"fchmod:{oct(mode)}")
        return real_fchmod(fd, mode)

    def track_fsync(fd):
        events.append("fsync")
        return real_fsync(fd)

    def track_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        assert src_dir_fd is not None and src_dir_fd == dst_dir_fd
        events.append("replace")
        return real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(state.os, "write", short_write)
    monkeypatch.setattr(state.os, "fchmod", track_fchmod)
    monkeypatch.setattr(state.os, "fsync", track_fsync)
    monkeypatch.setattr(state.os, "replace", track_replace)
    state.write_state({"services": [{"label": "chunked"}], "hidden": []})
    assert state._read(target) == {"services": [{"label": "chunked"}], "hidden": []}
    assert events == ["fchmod:0o600", "fsync", "replace", "fsync"]

    # Zero-byte write fails and cleans up temp file, preserving existing state
    monkeypatch.setattr(state.os, "write", lambda _fd, _data: 0)
    with pytest.raises(OSError):
        state.write_state({"services": [{"label": "broken"}]})
    assert list(nested_dir.iterdir()) == [target]
    assert state._read(target) == {"services": [{"label": "chunked"}], "hidden": []}

    # BaseException (KeyboardInterrupt) during fsync unlinks temp file cleanly
    monkeypatch.setattr(state.os, "write", real_write)

    def _interrupt(_fd):
        raise KeyboardInterrupt("stop")

    monkeypatch.setattr(state.os, "fsync", _interrupt)
    with pytest.raises(KeyboardInterrupt):
        state.write_state({"services": [{"label": "interrupted"}]})
    assert list(nested_dir.iterdir()) == [target]
    assert state._read(target) == {"services": [{"label": "chunked"}], "hidden": []}


def test_run_inventory_list_subprocess_hardening_and_diagnostics(caplog, monkeypatch) -> None:
    import logging
    import subprocess
    from types import SimpleNamespace
    from typing import Any

    import pytest

    class _SubInt(int):
        pass

    class _SubFloat(float):
        pass

    bad_timeouts: list[Any] = [0, -1, float("nan"), float("inf"), True, "30", 10**400, _SubInt(5), _SubFloat(5.0)]
    for bad_timeout in bad_timeouts:
        with pytest.raises(ValueError):
            state._validate_timeout(bad_timeout)

    captured: dict[str, object] = {}

    class FakeContext:
        def inventory_args(self) -> list[str]:
            return ["-i", "inventory.yml"]

    monkeypatch.setattr("control.lib.ansible_context.resolve_ansible_context", lambda _root: FakeContext())
    monkeypatch.setattr("control.lib.ansible_context.require_inventory", lambda _ctx: None)
    monkeypatch.setattr("control.lib.ansible_context.resolved_env", lambda _root: {"PATH": "/usr/bin"})

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured.update(kwargs)
        return SimpleNamespace(
            stdout=(
                '{"stayturgid": {"hosts": ["dev1", "bad\\nhost", "dev\\u202ebad", '
                '"dev\\u200bbad", "dev\\u2028bad", "dev\\u2029bad", "", " pad ", 123]}}'
            )
        )

    monkeypatch.setattr(state.subprocess, "run", fake_run)
    state._known_android_devices.cache_clear()
    try:
        assert state._known_android_devices() == frozenset({"dev1"})
        assert captured["stdin"] is subprocess.DEVNULL
        assert captured["encoding"] == "utf-8"
        assert captured["errors"] == "replace"
        assert captured["check"] is True
        assert isinstance(captured["timeout"], float) and captured["timeout"] > 0

        # Non-finite JSON from ansible-inventory falls back safely
        monkeypatch.setattr(
            state.subprocess,
            "run",
            lambda *_a, **_k: SimpleNamespace(stdout='{"stayturgid": {"hosts": []}, "x": NaN}'),
        )
        state._known_android_devices.cache_clear()
        assert state._known_android_devices() == state._KNOWN_ANDROID_DEVICES_FALLBACK

        # Oversized stdout from ansible-inventory falls back safely
        monkeypatch.setattr(
            state.subprocess,
            "run",
            lambda *_a, **_k: SimpleNamespace(stdout='{"a": "' + ("x" * (state._MAX_STATE_BYTES + 1)) + '"}'),
        )
        state._known_android_devices.cache_clear()
        assert state._known_android_devices() == state._KNOWN_ANDROID_DEVICES_FALLBACK

        # CalledProcessError diagnostics do not leak stderr/stdout/cmd
        secret = "SUPER_SECRET_TOKEN_XYZ"

        def fail_run(*_a, **_k):
            raise subprocess.CalledProcessError(
                returncode=7,
                cmd=["ansible-inventory", secret],
                output=secret,
                stderr=secret,
            )

        monkeypatch.setattr(state.subprocess, "run", fail_run)
        caplog.set_level(logging.DEBUG, logger="control.landing.state")
        caplog.clear()
        state._known_android_devices.cache_clear()
        assert state._known_android_devices() == state._KNOWN_ANDROID_DEVICES_FALLBACK
        assert secret not in caplog.text
        assert "7" in caplog.text

        # TimeoutExpired diagnostics do not leak cmd/stdout/stderr
        def timeout_run(*_a, **_k):
            raise subprocess.TimeoutExpired(cmd=["ansible-inventory", secret], timeout=30, output=secret, stderr=secret)

        monkeypatch.setattr(state.subprocess, "run", timeout_run)
        caplog.clear()
        state._known_android_devices.cache_clear()
        assert state._known_android_devices() == state._KNOWN_ANDROID_DEVICES_FALLBACK
        assert secret not in caplog.text

        # Invalid configured timeout falls back
        monkeypatch.setattr(state, "_INVENTORY_TIMEOUT_SECONDS", float("nan"))
        state._known_android_devices.cache_clear()
        assert state._known_android_devices() == state._KNOWN_ANDROID_DEVICES_FALLBACK
    finally:
        state._known_android_devices.cache_clear()


def test_natural_sort_and_helpers_handle_huge_digits_shapes_and_controls(monkeypatch) -> None:
    from typing import Any

    state._known_android_devices.cache_clear()
    monkeypatch.setattr(state, "_known_android_devices", lambda: frozenset({"dev1"}))

    # Numeric-aware, leading-zero tolerant, mixed text/number safe, 5000-digit safe
    ordered = sorted(["dev10", "dev2", "dev01", "1a", "a1"], key=state.natural_sort_key)
    assert ordered == ["1a", "a1", "dev01", "dev2", "dev10"]
    assert state.natural_sort_key("9" * 5000) < state.natural_sort_key("1" + "0" * 5000)
    assert state.natural_sort_key("007") == state.natural_sort_key("7")
    assert state.natural_sort_key(None) == []
    assert state.natural_sort_key("a\x1b[31m\nb") == state.natural_sort_key("a [31m b")
    assert state._clean_text("a\u202eb\u200bc\u2028d\u2029e") == "a b c d e"
    assert state._sanitize_diagnostic("x\u202ey\u200bz\u2028w\u2029v") == "x y z w v"

    # Non-dict / non-list / non-str / control-char guards
    non_dict: Any = "not-a-dict"
    non_list: Any = "not-a-list"
    assert state.service_sort_key(non_dict) == (3, [], [])
    assert state.get_os_category(non_dict) == "Other"
    assert state.get_os_category({"group": 123}) == "Other"
    assert state.get_os_category({"group": "mac\n"}) == "MacOS"
    assert state.get_clean_display_label({"label": "dev1\tSSH\x00"}, "dev1") == "SSH"
    assert state.get_clean_display_label({"label": "Hello"}, "") == "Hello"
    assert state.get_clean_display_label({"label": None}, "dev1") == ""
    assert state.get_clean_display_label(non_dict, "dev1") == ""

    # Empty Android device name does not suppress example devices
    mixed: Any = [
        {"group": "devices", "label": "oneui-device FIRERPA"},
        {"group": "devices", "label": ""},
        "invalid-entry",
        {"group": "mac", "label": "Mac\nHome"},
    ]
    filtered = state.filter_example_devices(mixed)
    assert len(filtered) == 3
    assert state.filter_example_devices(non_list) == []
    assert state.build_os_hierarchy(non_list) == []

    bad_hierarchy_input: Any = [
        "bad-item",
        {"group": "mac", "label": "Mac\x1bApp"},
        {"group": "devices", "label": "oneui-device FIRERPA"},
        {"group": "devices", "label": "dev1 App 10"},
        {"group": "devices", "label": "dev1 App 2"},
    ]
    hierarchy = state.build_os_hierarchy(bad_hierarchy_input)
    assert [section["os"] for section in hierarchy] == ["MacOS", "Android"]
    android_devices = hierarchy[1]["devices"]
    assert [dev["name"] for dev in android_devices] == ["dev1"]
    assert [svc["display_label"] for svc in android_devices[0]["services"]] == ["App 2", "App 10"]
    assert hierarchy[0]["devices"][0]["services"][0]["display_label"] == "Mac App"
