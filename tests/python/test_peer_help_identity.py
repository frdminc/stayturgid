"""#328: both peer-help adb helpers verify the target's ro.serialno before acting (fail closed)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "bin"))
sys.path.insert(0, str(REPO / "device" / "termux" / "py"))

import fire_peer_help as fph
import stayturgid_peer_help as dph

SERIAL = "HD8SERIAL1"
TARGET = "192.0.2.13:5555"


def _fake_adb(serial_reply, rc=0, listed=()):
    """Stand-in for ``_adb``: records argv, answers ro.serialno; ``listed`` are transports adb already holds."""
    calls: list[tuple[str, ...]] = []

    def adb(*args, timeout=45):
        calls.append(args)
        if args == ("devices",):
            out = "List of devices attached\n" + "".join("%s\tdevice\n" % t for t in listed)
            return subprocess.CompletedProcess(["adb", *args], 0, out, "")
        if args[-2:] == ("getprop", "ro.serialno"):
            return subprocess.CompletedProcess(["adb", *args], rc, serial_reply, "")
        return subprocess.CompletedProcess(["adb", *args], 0, "", "")

    return adb, calls


MODULES = pytest.mark.parametrize("module", [fph, dph], ids=["mac", "device"])


@MODULES
def test_matching_serial_passes_and_stays_connected(monkeypatch, module):
    adb, calls = _fake_adb(SERIAL + "\r\n")
    monkeypatch.setattr(module, "_adb", adb)
    module.verify_identity(TARGET, SERIAL)
    assert ("-s", TARGET, "shell", "getprop", "ro.serialno") in calls
    assert not any(c[0] == "disconnect" for c in calls)


@MODULES
@pytest.mark.parametrize(
    "reply, rc, why",
    [
        ("OTHERPHONE\n", 0, "OTHERPHONE"),
        ("", 0, "could not read"),
        ("", 1, "could not read"),
        (SERIAL, 1, "could not read"),
    ],
)
def test_mismatch_or_unreadable_serial_disconnects_and_refuses(monkeypatch, module, reply, rc, why):
    adb, calls = _fake_adb(reply, rc)
    monkeypatch.setattr(module, "_adb", adb)
    with pytest.raises(SystemExit, match=why):
        module.verify_identity(TARGET, SERIAL)
    assert ("disconnect", TARGET) in calls


@MODULES
@pytest.mark.parametrize("serial", [None, "", "-", "a b", "x;rm -rf /", "--version"])
def test_unknown_or_malformed_requester_serial_refuses_without_reading_the_device(monkeypatch, module, serial):
    adb, calls = _fake_adb(SERIAL)
    monkeypatch.setattr(module, "_adb", adb)
    with pytest.raises(SystemExit, match="no valid requester USB serial"):
        module.verify_identity(TARGET, serial)
    assert not any(c[-2:] == ("getprop", "ro.serialno") for c in calls)


def _entry(module, verb="shizuku-start", serial=SERIAL):
    if module is fph:
        return lambda: fph.run_verb(verb, TARGET, 9012, serial)
    return lambda: dph.main([verb, "--target", TARGET, "--serial", serial, "--port", "9012"])


@MODULES
@pytest.mark.parametrize("verb", ["handsets-start", "shizuku-start", "ping", "status"])
def test_no_verb_acts_on_a_target_that_fails_the_identity_check(monkeypatch, module, verb):
    adb, calls = _fake_adb("OTHERPHONE")
    monkeypatch.setattr(module, "_adb", adb)
    monkeypatch.setattr(module, "_ensure_connected", lambda target, timeout=20: None)
    for name in ("cmd_ping", "cmd_status", "cmd_handsets_start", "cmd_shizuku_start", "_shell", "_push_jar"):
        monkeypatch.setattr(module, name, lambda *a, **k: pytest.fail("a verb ran on the wrong device"))
    with pytest.raises(SystemExit, match="OTHERPHONE"):
        _entry(module, verb)()
    assert ("disconnect", TARGET) in calls


@MODULES
def test_a_verified_target_reaches_the_verb(monkeypatch, module):
    adb, _ = _fake_adb(SERIAL)
    monkeypatch.setattr(module, "_adb", adb)
    monkeypatch.setattr(module, "_ensure_connected", lambda target, timeout=20: None)
    monkeypatch.setattr(module, "cmd_shizuku_start", lambda target: 0)
    assert _entry(module)() == 0


def test_device_helper_requires_serial_on_the_command_line():
    with pytest.raises(SystemExit) as exc:
        dph.main(["ping", "--target", TARGET])
    assert exc.value.code == 2


REQUESTER = "hd8"
TAILSCALE_IP = "100.64.0.13"
TAILSCALE_TARGET = "%s:5555" % TAILSCALE_IP
OTHER_SERIAL = "OTHERPHONE1"
OTHER_TARGET = "192.0.2.44:5555"
HELPER_SERIAL = "HELPERSERIAL1"
HELPER_TARGET = "192.0.2.99:5555"


def _write_registry(tmp_path, module, *, peers=None, requesters=None):
    """Write a valid Termux peers file or Mac peerhelp-requesters.json and return its path."""
    if module is dph:
        path = tmp_path / "peers"
        data = {
            "self": {
                "name": "s24",
                "tailscale": "100.64.0.99",
                "lan": "192.0.2.99",
                "usb_serial": HELPER_SERIAL,
            },
            "peers": peers
            if peers is not None
            else [
                {
                    "name": REQUESTER,
                    "kind": "termux",
                    "tailscale": TAILSCALE_IP,
                    "lan": "192.0.2.13",
                    "usb_serial": SERIAL,
                },
                {
                    "name": "other",
                    "kind": "termux",
                    "tailscale": "100.64.0.44",
                    "lan": "192.0.2.44",
                    "usb_serial": OTHER_SERIAL,
                },
                {
                    "name": "mac",
                    "kind": "mac",
                    "tailscale": "100.64.0.1",
                    "lan": "192.0.2.1",
                    "usb_serial": "",
                },
            ],
        }
        path.write_text(json.dumps(data), encoding="utf-8")
        return path
    path = tmp_path / "peerhelp-requesters.json"
    data = (
        requesters
        if requesters is not None
        else {
            REQUESTER: {"usb_serial": SERIAL, "tailscale": TAILSCALE_IP, "lan": "192.0.2.13"},
            "other": {"usb_serial": OTHER_SERIAL, "tailscale": "100.64.0.44", "lan": "192.0.2.44"},
        }
    )
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _set_registry(monkeypatch, module, path):
    attr = "DEFAULT_PEERS_PATH" if module is dph else "DEFAULT_REQUESTERS_PATH"
    monkeypatch.setattr(module, attr, str(path) if module is dph else path)


def _forbid_adb(monkeypatch, module):
    monkeypatch.setattr(module, "_adb", lambda *a, **k: pytest.fail("adb ran on a denied request"))
    monkeypatch.setattr(module, "_ensure_connected", lambda *a, **k: pytest.fail("connected on a denied request"))


def test_device_helper_reads_the_forcecommand_arguments_from_the_environment(monkeypatch, tmp_path):
    _set_registry(monkeypatch, dph, _write_registry(tmp_path, dph))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "status --target %s --serial %s --port 9012" % (TARGET, SERIAL))
    adb, _ = _fake_adb(SERIAL)
    monkeypatch.setattr(dph, "_adb", adb)
    monkeypatch.setattr(dph, "_ensure_connected", lambda target, timeout=20: None)
    seen = []
    monkeypatch.setattr(dph, "cmd_status", lambda target: seen.append(target) or 0)
    assert dph.main(["--requester", REQUESTER]) == 0
    assert seen == [TARGET]


def test_device_helper_force_command_without_serial_is_refused(monkeypatch, tmp_path):
    _set_registry(monkeypatch, dph, _write_registry(tmp_path, dph))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "status --target %s --port 9012" % TARGET)
    monkeypatch.setattr(dph, "_adb", lambda *a, **k: pytest.fail("no adb before the arguments are valid"))
    with pytest.raises(SystemExit) as exc:
        dph.main(["--requester", REQUESTER])
    assert exc.value.code == 2


@MODULES
@pytest.mark.parametrize("verb", ["handsets-start", "shizuku-start", "ping", "status"])
@pytest.mark.parametrize("serial", ["", "-", "a b", "--version"])
def test_bad_serial_does_no_adb_work_at_all(monkeypatch, module, verb, serial):
    monkeypatch.setattr(module, "_adb", lambda *a, **k: pytest.fail("adb ran for an invalid serial"))
    monkeypatch.setattr(module, "_ensure_connected", lambda *a, **k: pytest.fail("connected for an invalid serial"))
    with pytest.raises(SystemExit):
        _entry(module, verb, serial)()


@MODULES
@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1:5555",
        "localhost:5555",
        "0.0.0.0:5555",
        "224.0.0.1:5555",
        "4HW0123456789",
        "192.0.2.13:5556",
        "192.0.2.13",
        "999.1.1.1:5555",
        "host.example:5555",
        "192.0.2.13:5555 --x",
        "[::1]:5555",
    ],
)
def test_only_ipv4_5555_targets_are_driven(monkeypatch, module, target):
    """Loopback (the helper's own adbd) and a USB serial the local adb server lists are never valid targets."""
    monkeypatch.setattr(module, "_adb", lambda *a, **k: pytest.fail("adb ran for an invalid target"))
    monkeypatch.setattr(module, "_ensure_connected", lambda *a, **k: pytest.fail("connected to an invalid target"))
    with pytest.raises(SystemExit, match="peer help only drives"):
        module._identity_checked(target, SERIAL)


@MODULES
def test_mismatch_disconnects_a_transport_this_request_created(monkeypatch, module):
    adb, calls = _fake_adb("OTHERPHONE")
    monkeypatch.setattr(module, "_adb", adb)
    monkeypatch.setattr(module, "_ensure_connected", lambda target, timeout=20: None)
    with pytest.raises(SystemExit, match="OTHERPHONE"):
        module._identity_checked(TARGET, SERIAL)
    assert ("disconnect", TARGET) in calls


@MODULES
def test_mismatch_leaves_a_transport_the_adb_server_already_held(monkeypatch, module):
    """The stale address may be another phone the helper's other tooling is using (adversary M1)."""
    adb, calls = _fake_adb("OTHERPHONE", listed=[TARGET])
    monkeypatch.setattr(module, "_adb", adb)
    monkeypatch.setattr(module, "_ensure_connected", lambda target, timeout=20: None)
    monkeypatch.setattr(module, "cmd_shizuku_start", lambda target: pytest.fail("verb ran on the wrong device"))
    with pytest.raises(SystemExit, match="OTHERPHONE"):
        _entry(module)()
    assert not any(c[0] == "disconnect" for c in calls)


# --- #332: server-side requester binding (fail closed) ---


@MODULES
@pytest.mark.parametrize("target", [TAILSCALE_TARGET, TARGET], ids=["tailscale", "lan"])
def test_requester_binding_allows_matching_registered_ip_and_serial(monkeypatch, tmp_path, module, target):
    _set_registry(monkeypatch, module, _write_registry(tmp_path, module))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "status --target %s --serial %s --port 9012" % (target, SERIAL))
    adb, _ = _fake_adb(SERIAL)
    monkeypatch.setattr(module, "_adb", adb)
    monkeypatch.setattr(module, "_ensure_connected", lambda t, timeout=20: None)
    seen = []
    monkeypatch.setattr(module, "cmd_status", lambda t: seen.append(t) or 0)
    assert module.main(["--requester", REQUESTER]) == 0
    assert seen == [target]


@MODULES
@pytest.mark.parametrize(
    "target, serial",
    [
        (OTHER_TARGET, OTHER_SERIAL),
        (OTHER_TARGET, SERIAL),
        (TARGET, OTHER_SERIAL),
        (HELPER_TARGET, HELPER_SERIAL),
    ],
    ids=["other-phone-both", "other-phone-ip", "other-phone-serial", "helper-self"],
)
def test_requester_binding_denies_other_phone_or_helper_before_adb(
    monkeypatch, tmp_path, module, capsys, target, serial
):
    _set_registry(monkeypatch, module, _write_registry(tmp_path, module))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "ping --target %s --serial %s --port 9012" % (target, serial))
    _forbid_adb(monkeypatch, module)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err


@MODULES
@pytest.mark.parametrize(
    "trusted_argv",
    [
        [],
        ["--requester"],
        ["--requester", ""],
        ["--requester", "hd8\n"],
        ["--requester", "hd8;id"],
        ["--requester", REQUESTER, "--requester", "other"],
        ["--requester", REQUESTER, "--extra", "flag"],
        ["--requester", "unknown-host"],
    ],
)
def test_ssh_mode_denies_missing_or_invalid_server_side_requester(monkeypatch, tmp_path, module, capsys, trusted_argv):
    _set_registry(monkeypatch, module, _write_registry(tmp_path, module))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "ping --target %s --serial %s --port 9012" % (TARGET, SERIAL))
    _forbid_adb(monkeypatch, module)
    assert module.main(trusted_argv) == 1
    assert "denied" in capsys.readouterr().err


@MODULES
@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "ping --target %s --serial %s --requester other" % (TARGET, SERIAL),
        "ping --target %s --serial %s --requester=other" % (TARGET, SERIAL),
        "ping --target %s --serial %s --peers-json=/tmp/evil" % (TARGET, SERIAL),
        "ping --target %s --serial %s --peers-json /tmp/evil" % (TARGET, SERIAL),
        "ping --target %s --serial %s --requesters-json=/tmp/evil" % (TARGET, SERIAL),
        "ping --target %s --serial %s --requesters-json /tmp/evil" % (TARGET, SERIAL),
        "ping --target %s --serial %s -- --requester other" % (TARGET, SERIAL),
        "ping --target 'unclosed",
    ],
)
def test_ssh_original_command_smuggling_and_empty_are_denied(monkeypatch, tmp_path, module, capsys, raw):
    _set_registry(monkeypatch, module, _write_registry(tmp_path, module))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", raw)
    _forbid_adb(monkeypatch, module)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err


@MODULES
def test_missing_symlinked_corrupt_or_oversized_registry_is_denied(monkeypatch, tmp_path, module, capsys):
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "ping --target %s --serial %s --port 9012" % (TARGET, SERIAL))
    _forbid_adb(monkeypatch, module)

    # Missing file
    _set_registry(monkeypatch, module, tmp_path / "missing.json")
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err

    # Symlink to a valid file
    real = _write_registry(tmp_path, module)
    link = tmp_path / "link.json"
    link.symlink_to(real)
    _set_registry(monkeypatch, module, link)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err

    # Corrupt JSON
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    _set_registry(monkeypatch, module, bad)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err

    # Duplicate JSON key
    dup = tmp_path / "dup.json"
    if module is dph:
        dup.write_text('{"peers": [], "peers": []}', encoding="utf-8")
    else:
        dup.write_text('{"hd8": {}, "hd8": {}}', encoding="utf-8")
    _set_registry(monkeypatch, module, dup)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err

    # Non-dict JSON root
    arr = tmp_path / "arr.json"
    arr.write_text("[]", encoding="utf-8")
    _set_registry(monkeypatch, module, arr)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err

    # Oversized JSON
    huge = tmp_path / "huge.json"
    huge.write_text(" " * (module._MAX_REGISTRY_BYTES + 1) + "{}", encoding="utf-8")
    _set_registry(monkeypatch, module, huge)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err


@MODULES
def test_ssh_mode_ignores_env_registry_override_but_direct_cli_honors_it(monkeypatch, tmp_path, module, capsys):
    env_var = "STAYTURGID_PEERS_JSON" if module is dph else "STAYTURGID_PEERHELP_REQUESTERS"
    valid_reg = _write_registry(tmp_path, module)
    _set_registry(monkeypatch, module, tmp_path / "missing-default.json")
    monkeypatch.setenv(env_var, str(valid_reg))

    # SSH ForceCommand mode must ignore the env-var override and fail closed on the missing default path.
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "status --target %s --serial %s --port 9012" % (TARGET, SERIAL))
    _forbid_adb(monkeypatch, module)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err

    # Direct CLI (no SSH_ORIGINAL_COMMAND) still honors the env-var override.
    monkeypatch.delenv("SSH_ORIGINAL_COMMAND", raising=False)
    adb, _ = _fake_adb(SERIAL)
    monkeypatch.setattr(module, "_adb", adb)
    monkeypatch.setattr(module, "_ensure_connected", lambda t, timeout=20: None)
    seen = []
    monkeypatch.setattr(module, "cmd_status", lambda t: seen.append(t) or 0)
    assert module.main(["status", "--target", TARGET, "--serial", SERIAL, "--requester", REQUESTER]) == 0
    assert seen == [TARGET]


def test_device_helper_denies_duplicate_peer_entries(monkeypatch, tmp_path, capsys):
    dup_peers = [
        {"name": REQUESTER, "kind": "termux", "tailscale": TAILSCALE_IP, "lan": "192.0.2.13", "usb_serial": SERIAL},
        {
            "name": REQUESTER,
            "kind": "termux",
            "tailscale": "100.64.0.44",
            "lan": "192.0.2.44",
            "usb_serial": OTHER_SERIAL,
        },
    ]
    _set_registry(monkeypatch, dph, _write_registry(tmp_path, dph, peers=dup_peers))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "ping --target %s --serial %s --port 9012" % (TARGET, SERIAL))
    _forbid_adb(monkeypatch, dph)
    assert dph.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err


@MODULES
@pytest.mark.parametrize(
    "serial_val, tailscale_val, lan_val",
    [
        ("", TAILSCALE_IP, "192.0.2.13"),
        ("-", TAILSCALE_IP, "192.0.2.13"),
        (SERIAL, "127.0.0.1", "0.0.0.0"),
        (SERIAL, "224.0.0.1", "127.0.0.5"),
    ],
    ids=["empty-serial", "dash-serial", "loopback-and-unspecified", "multicast-and-loopback"],
)
def test_registry_with_empty_serial_or_disallowed_ips_is_denied(
    monkeypatch, tmp_path, module, capsys, serial_val, tailscale_val, lan_val
):
    if module is dph:
        path = _write_registry(
            tmp_path,
            dph,
            peers=[
                {
                    "name": REQUESTER,
                    "kind": "termux",
                    "tailscale": tailscale_val,
                    "lan": lan_val,
                    "usb_serial": serial_val,
                }
            ],
        )
    else:
        path = _write_registry(
            tmp_path,
            fph,
            requesters={REQUESTER: {"usb_serial": serial_val, "tailscale": tailscale_val, "lan": lan_val}},
        )
    _set_registry(monkeypatch, module, path)
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "ping --target %s --serial %s --port 9012" % (TARGET, SERIAL))
    _forbid_adb(monkeypatch, module)
    assert module.main(["--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err


@MODULES
def test_direct_cli_with_requester_enforces_registry(monkeypatch, tmp_path, module, capsys):
    _set_registry(monkeypatch, module, _write_registry(tmp_path, module))
    monkeypatch.delenv("SSH_ORIGINAL_COMMAND", raising=False)
    _forbid_adb(monkeypatch, module)
    assert module.main(["ping", "--target", OTHER_TARGET, "--serial", OTHER_SERIAL, "--requester", REQUESTER]) == 1
    assert "denied" in capsys.readouterr().err


def test_force_wrapper_passes_trusted_argv():
    wrapper = (REPO / "device" / "termux" / "bin" / "stayturgid-peer-help-force.sh").read_text(encoding="utf-8")
    unset_line = "unset STAYTURGID_PEERS_JSON PYTHONINSPECT PYTHONPATH"
    exec_line = 'exec python3 "$HOME/.stayturgid/bin/stayturgid_peer_help.py" "$@"'
    assert unset_line in wrapper
    assert exec_line in wrapper
    assert wrapper.index(unset_line) < wrapper.index(exec_line)
    assert "SSH_ORIGINAL_COMMAND" not in wrapper


def test_peers_json_template_emits_usb_serial_and_valid_json():
    import jinja2

    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(
            str(REPO / "ansible_collections/stayturgid/termux/roles/termux_userland/templates")
        )
    )
    env.filters["to_json"] = json.dumps
    env.filters["bool"] = bool
    out = env.get_template("peers.json.j2").render(
        inventory_hostname="s24",
        ansible_host="100.64.0.99",
        device_lan_ip="192.0.2.99",
        device_usb_serial=HELPER_SERIAL,
        stayturgid_handsets_port=9012,
        ansible_port=8022,
        ansible_user="termux",
        groups={"stayturgid": ["s24", REQUESTER]},
        stayturgid_ssh_mesh_group="stayturgid",
        stayturgid_mac_peer={"tailscale": "100.64.0.1", "lan": "192.0.2.1", "port": 22},
        hostvars={
            REQUESTER: {
                "ansible_host": TAILSCALE_IP,
                "device_lan_ip": "192.0.2.13",
                "device_usb_serial": SERIAL,
                "stayturgid_no_local_adb": True,
                "ansible_user": "termux",
                "ansible_port": 8022,
            }
        },
    )
    parsed = json.loads(out)
    termux_peer = next(p for p in parsed["peers"] if p["name"] == REQUESTER)
    mac_peer = next(p for p in parsed["peers"] if p["name"] == "mac")
    assert termux_peer["kind"] == "termux"
    assert termux_peer["usb_serial"] == SERIAL
    assert mac_peer["kind"] == "mac"
    assert mac_peer["usb_serial"] == ""


def test_playbooks_bind_requester_and_write_private_registry():
    import jinja2
    import yaml

    force_play = yaml.safe_load((REPO / "ansible/playbooks/fleet/peerhelp-force.yml").read_text(encoding="utf-8"))
    tasks = force_play[0]["tasks"]
    assert_task = next(t for t in tasks if "ansible.builtin.assert" in t)
    assert any("^[A-Za-z0-9._-]{1,128}" in expr for expr in assert_task["ansible.builtin.assert"]["that"])
    auth_task = next(t for t in tasks if "ansible.posix.authorized_key" in t)
    assert "--requester {{ item }}" in auth_task["ansible.posix.authorized_key"]["key_options"]

    agent_tasks = yaml.safe_load((REPO / "ansible/roles/control_node/tasks/agents.yml").read_text(encoding="utf-8"))
    dir_task = next(t for t in agent_tasks if t.get("name") == "Ensure peer-help requester registry directory exists")
    assert dir_task["ansible.builtin.file"]["mode"] == "0700"
    conf_dir_task = next(t for t in agent_tasks if t.get("name") == "Ensure config directory exists (private)")
    assert conf_dir_task["ansible.builtin.file"]["mode"] == "0700"

    reg_assert_idx = next(
        i
        for i, t in enumerate(agent_tasks)
        if t.get("name") == "Require live device LAN IPs before writing peer-help requester registry"
    )
    reg_task_idx = next(
        i
        for i, t in enumerate(agent_tasks)
        if t.get("name") == "Write peer-help requester registry for Mac ForceCommand"
    )
    assert reg_assert_idx < reg_task_idx
    assert agent_tasks[reg_assert_idx]["ansible.builtin.assert"]["that"] == [
        "stayturgid_live_lan_ips is defined",
        "stayturgid_live_lan_ips is mapping",
    ]
    reg_task = agent_tasks[reg_task_idx]
    copy_spec = reg_task["ansible.builtin.copy"]
    assert copy_spec["dest"].endswith("/.config/stayturgid/peerhelp-requesters.json")
    assert copy_spec["mode"] == "0600"

    env = jinja2.Environment()
    env.filters["to_nice_json"] = lambda v: json.dumps(v, indent=2, sort_keys=True)
    env.filters["bool"] = bool
    tmpl = env.from_string(copy_spec["content"])
    rendered = tmpl.render(
        groups={"stayturgid": ["s24", REQUESTER, "hd10"]},
        stayturgid_live_lan_ips={
            "s24": {"ip": "192.0.2.13"},  # DHCP took hd8's stale inventory fallback
            "hd10": {"ip": " 192.0.2.55 "},
        },
        hostvars={
            "s24": {
                "stayturgid_no_local_adb": False,
                "device_usb_serial": HELPER_SERIAL,
                "ansible_host": "100.64.0.99",
                "device_lan_ip": "192.0.2.99",
            },
            REQUESTER: {
                "stayturgid_no_local_adb": True,
                "device_usb_serial": SERIAL,
                "ansible_host": TAILSCALE_IP,
                "device_lan_ip": "192.0.2.13",
            },
            "hd10": {
                "stayturgid_no_local_adb": True,
                "device_usb_serial": OTHER_SERIAL,
                "ansible_host": "100.64.0.55",
                "device_lan_ip": "192.0.2.10",
            },
        },
    )
    reg_data = json.loads(rendered)
    assert list(sorted(reg_data)) == ["hd10", REQUESTER]
    assert reg_data[REQUESTER] == {"usb_serial": SERIAL, "tailscale": TAILSCALE_IP, "lan": ""}
    assert reg_data["hd10"] == {"usb_serial": OTHER_SERIAL, "tailscale": "100.64.0.55", "lan": "192.0.2.55"}

    # Mutual live DHCP collision clears lan for BOTH hosts, including whitespace-padded IPs.
    fire_hostvars = {
        REQUESTER: {
            "stayturgid_no_local_adb": True,
            "device_usb_serial": SERIAL,
            "ansible_host": TAILSCALE_IP,
            "device_lan_ip": "192.0.2.13",
        },
        "hd10": {
            "stayturgid_no_local_adb": True,
            "device_usb_serial": OTHER_SERIAL,
            "ansible_host": "100.64.0.55",
            "device_lan_ip": "192.0.2.55",
        },
    }
    mutual = json.loads(
        tmpl.render(
            groups={"stayturgid": [REQUESTER, "hd10"]},
            stayturgid_live_lan_ips={
                REQUESTER: {"ip": "192.0.2.13"},
                "hd10": {"ip": " 192.0.2.13 "},
            },
            hostvars=fire_hostvars,
        )
    )
    assert mutual[REQUESTER]["lan"] == ""
    assert mutual["hd10"]["lan"] == ""

    # Static-fallback collision (with empty live mapping) clears lan for BOTH hosts.
    static_dup = json.loads(
        tmpl.render(
            groups={"stayturgid": [REQUESTER, "hd10"]},
            stayturgid_live_lan_ips={},
            hostvars={
                REQUESTER: {**fire_hostvars[REQUESTER], "device_lan_ip": "192.0.2.13"},
                "hd10": {**fire_hostvars["hd10"], "device_lan_ip": " 192.0.2.13 "},
            },
        )
    )
    assert static_dup[REQUESTER]["lan"] == ""
    assert static_dup["hd10"]["lan"] == ""

    # Undefined stayturgid_live_lan_ips fails closed (empty lan, no static fallback).
    undef = json.loads(tmpl.render(groups={"stayturgid": [REQUESTER, "hd10"]}, hostvars=fire_hostvars))
    assert undef[REQUESTER]["lan"] == ""
    assert undef["hd10"]["lan"] == ""

    mac_assert = next(
        t
        for t in agent_tasks
        if t.get("name") == "Validate Fire requester hostnames before Mac ForceCommand interpolation"
    )
    assert any("^[A-Za-z0-9._-]{1,128}" in expr for expr in mac_assert["ansible.builtin.assert"]["that"])
    mac_auth = next(t for t in agent_tasks if t.get("name") == "Install Fire peer-help keys on Mac with ForceCommand")
    assert "--requester {{ item.item }}" in mac_auth["ansible.posix.authorized_key"]["key_options"]
