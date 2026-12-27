"""Regression tests for the native-agent peer provisioning helper."""

import importlib.util
import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

MODULE_PATH = Path(__file__).resolve().parents[2] / "control" / "tools" / "native-agent" / "provision_peer.py"
SPEC = importlib.util.spec_from_file_location("provision_peer", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
provision_peer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(provision_peer)


def test_default_package_resolution_deduplicates_release_probe(monkeypatch):
    seen = []

    def installed(_serial, package):
        seen.append(package)
        return package == provision_peer.DEBUG_PKG

    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer.adb, "package_installed", installed)

    assert provision_peer._resolve_pkg("device") == provision_peer.DEBUG_PKG
    assert seen == [provision_peer.DEFAULT_PKG, provision_peer.DEBUG_PKG]


def test_explicit_package_override_does_not_fall_through(monkeypatch):
    seen = []

    def installed(_serial, package):
        seen.append(package)
        return package == provision_peer.DEFAULT_PKG

    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", "com.example.agent")
    monkeypatch.setattr(provision_peer, "PKG", "com.example.agent")
    monkeypatch.setattr(provision_peer.adb, "package_installed", installed)

    assert provision_peer._resolve_pkg("device") is None
    assert seen == ["com.example.agent"]


def test_set_target_reminder_uses_mac_adb_transport_not_peer_tailscale_ip(monkeypatch):
    """#66: the Mac is frequently USB-only for a target whose peer reaches it over
    Tailscale — set_target_reminder must reverse-resolve to the Mac's own adb
    transport (USB serial here) for the shell commands, not the raw peer-facing
    Tailscale host:port, and must not `adb connect` a USB serial."""
    monkeypatch.setattr(provision_peer.adb, "alias_for_host", lambda host: "hd8" if host == "100.124.55.39" else None)
    monkeypatch.setattr(provision_peer.adb, "resolve_target", lambda alias: "USBSERIAL123" if alias == "hd8" else alias)
    connect_calls = []
    monkeypatch.setattr(provision_peer.adb, "run", lambda cmd, **kw: connect_calls.append(cmd))
    shell_targets = []

    def fake_adb(serial, *args, **kwargs):
        shell_targets.append(serial)
        return Mock(stdout="OK")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)

    provision_peer.set_target_reminder("100.124.55.39:5555")

    assert connect_calls == []  # USB serial never needs `adb connect`
    assert shell_targets == ["USBSERIAL123", "USBSERIAL123"]  # one per AGENT_PKGS entry


def test_set_target_reminder_falls_back_to_raw_target_when_host_unknown(monkeypatch):
    """A target not in devices.conf (no reverse-lookup alias) still gets a
    best-effort `adb connect` + shell against the raw host:port, matching the
    pre-existing behavior for ad-hoc targets."""
    monkeypatch.setattr(provision_peer.adb, "alias_for_host", lambda host: None)
    monkeypatch.setattr(provision_peer.adb, "resolve_target", lambda alias: alias)
    connect_calls = []
    monkeypatch.setattr(provision_peer.adb, "run", lambda cmd, **kw: connect_calls.append(cmd))
    shell_targets = []

    def fake_adb(serial, *args, **kwargs):
        shell_targets.append(serial)
        return Mock(stdout="OK")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)

    provision_peer.set_target_reminder("203.0.113.5:5555")

    assert connect_calls and connect_calls[0][-1] == "203.0.113.5:5555"
    assert shell_targets == ["203.0.113.5:5555", "203.0.113.5:5555"]


@pytest.mark.parametrize(
    "pkg",
    [
        "org.stayturgid.agent",
        "org.stayturgid.agent.debug",
        "moe.shizuku.privileged.api",
        "a.b",
        "a.1",
        "a." + "b" * 126,
    ],
)
def test_validate_pkg_accepts_valid(pkg):
    assert provision_peer._validate_pkg(pkg) == pkg


@pytest.mark.parametrize(
    "pkg",
    [
        "",
        "single",
        "1org.stayturgid.agent",
        "-org.stayturgid.agent",
        "org..stayturgid.agent",
        ".org.stayturgid.agent",
        "org.stayturgid.agent.",
        "org.stayturgid.agent-bad",
        "org.stayturgid.agent;id",
        "org.stayturgid.agent\n",
        "org.stayturgid.agent\x00",
        "org.stayturgid.agent\u200b",
        "org.stayturgid.agent\ud800",
        "org.stayturgid.agent\u2028",
        "org.stayturgid.agent\u2029",
        "a." + "b" * 127,
        None,
    ],
)
def test_validate_pkg_rejects_invalid(pkg):
    with pytest.raises(ValueError):
        provision_peer._validate_pkg(pkg)


@pytest.mark.parametrize(
    "target,expected_host,expected_port",
    [
        ("100.124.55.39:5555", "100.124.55.39", 5555),
        ("203.0.113.5:1", "203.0.113.5", 1),
        ("203.0.113.5:65535", "203.0.113.5", 65535),
        ("[::1]:5555", "::1", 5555),
        ("[2001:db8::1]:5555", "2001:db8::1", 5555),
        ("[::ffff:192.0.2.1]:5555", "::ffff:192.0.2.1", 5555),
        ("hd8:5555", "hd8", 5555),
        ("fire-tv-01.ts.net:5555", "fire-tv-01.ts.net", 5555),
        (("a" * 60 + ".") * 4 + "com:5555", ("a" * 60 + ".") * 4 + "com", 5555),
    ],
)
def test_parse_target_accepts_valid(target, expected_host, expected_port):
    assert provision_peer._parse_target(target) == (expected_host, expected_port)
    assert provision_peer._validate_target(target) == target


@pytest.mark.parametrize(
    "target",
    [
        "",
        "100.124.55.39",
        "100.124.55.39:",
        ":5555",
        "-host:5555",
        "100.124.55.39:0",
        "100.124.55.39:65536",
        "100.124.55.39:05555",
        "100.124.55.39:-5",
        "100.124.55.39:abc",
        "100.124.55.39:5555:6666",
        "100.124.55.39:5555;id",
        "100.124.55.39:5555$(id)",
        "100.124.55.39:5555`id`",
        "100.124.55.39:5555 ",
        " 100.124.55.39:5555",
        "100.124.55.39:5555\n",
        "100.124.55.39:5555\x00",
        "100.124.55.39:5555\u202e",
        "100.124.55.39:5555\ud800",
        "100.124.55.39:5555\u2028",
        "100.124.55.39:5555\u2029",
        "999.0.0.1:5555",
        "1.2.3.4.5:5555",
        "127.1:5555",
        "01.02.03.04:5555",
        "::1:5555",
        "[::1]:0",
        "[::1%eth0]:5555",
        "[100.124.55.39]:5555",
        "[not-ipv6]:5555",
        "[::1]5555",
        "[::1]]:5555",
        "host..example:5555",
        ".example.com:5555",
        "example.com.:5555",
        "host-.example:5555",
        "-host.example:5555",
        "foo.123:5555",
        ("a" * 64) + ".com:5555",
        ("a" * 60 + ".") * 4 + "abcdefghijkl:5555",
        None,
    ],
)
def test_validate_target_rejects_invalid(target):
    with pytest.raises(ValueError):
        provision_peer._validate_target(target)


@pytest.mark.parametrize(
    "device_id",
    [
        "hd8",
        "USBSERIAL123",
        "emulator-5554",
        "adb-R3CT123456-abcDEF._adb-tls-connect._tcp",
        "100.124.55.39:5555",
        "[2001:db8::1]:5555",
        "a" * 128,
    ],
)
def test_validate_peer_and_serial_accept_valid(device_id):
    assert provision_peer._validate_peer(device_id) == device_id
    assert provision_peer._validate_serial(device_id) == device_id


@pytest.mark.parametrize(
    "device_id",
    [
        "",
        "-s",
        ".hidden",
        "a..b",
        "bad;id",
        "bad$(id)",
        "bad id",
        "bad\nid",
        "bad\x00id",
        "bad\u200bid",
        "bad\ud800id",
        "bad\u2028id",
        "bad\u2029id",
        "100.124.55.39:99999",
        "a" * 129,
        None,
    ],
)
def test_validate_peer_and_serial_reject_invalid(device_id):
    with pytest.raises(ValueError):
        provision_peer._validate_peer(device_id)
    with pytest.raises(ValueError):
        provision_peer._validate_serial(device_id)


def test_provision_quotes_shell_tokens_and_serializes_strict_ascii_json(monkeypatch, capsys):
    calls = []

    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer, "STAGING", "/data/local/tmp/peer's dir;id.json")
    monkeypatch.setattr(provision_peer, "FILE_NAME", "peer file.json")
    monkeypatch.setattr(provision_peer.adb, "package_installed", lambda _s, p: p == provision_peer.DEFAULT_PKG)

    def fake_adb(serial, *args, **kwargs):
        calls.append((serial, args, kwargs))
        return Mock(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)

    rc = provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False)
    assert rc == 0

    push_call = calls[0]
    payload = push_call[2]["input_text"]
    assert payload.isascii()
    assert json.loads(payload) == {
        "targets": ["100.124.55.39:5555"],
        "shizuku_pkg": provision_peer.SHIZUKU_PKG,
    }
    assert push_call[1][1] == "cat > '/data/local/tmp/peer'\"'\"'s dir;id.json'"
    assert "run-as org.stayturgid.agent sh -c " in calls[1][1][1]
    assert (
        "'cat '\"'\"'/data/local/tmp/peer'\"'\"'\"'\"'\"'\"'\"'\"'s dir;id.json'\"'\"' > '\"'\"'files/peer file.json'\"'\"''"
        in calls[1][1][1]
    )
    assert calls[-1][1][1] == "rm -f '/data/local/tmp/peer'\"'\"'s dir;id.json'"
    assert "peer.json provisioned on USBSERIAL123" in capsys.readouterr().out


@pytest.mark.parametrize("failure_mode", ["push_nonzero", "runas_timeout", "cp_interrupt"])
def test_provision_cleans_up_staging_on_failure_or_interrupt(monkeypatch, failure_mode, capsys):
    cmds = []

    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer.adb, "package_installed", lambda _s, p: p == provision_peer.DEFAULT_PKG)

    def fake_adb(_serial, *args, **kwargs):
        cmd = args[1]
        cmds.append(cmd)
        if failure_mode == "push_nonzero" and cmd.startswith("cat > "):
            return Mock(returncode=1, stdout="", stderr="\x1b[31mdisk full https://u:p@example.com/a\x1b[0m")
        if failure_mode == "runas_timeout" and cmd.startswith("run-as "):
            raise subprocess.TimeoutExpired(cmd="adb", timeout=120)
        if failure_mode == "cp_interrupt" and cmd.startswith("cp "):
            raise KeyboardInterrupt()
        return Mock(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)

    if failure_mode == "push_nonzero":
        assert provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False) == 1
        err = capsys.readouterr().err
        assert "disk full https://***@example.com/a" in err
        assert "u:p" not in err
        assert "\x1b" not in err
    elif failure_mode == "runas_timeout":
        with pytest.raises(subprocess.TimeoutExpired):
            provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False)
    else:
        with pytest.raises(KeyboardInterrupt):
            provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False)

    assert cmds[-1] == f"rm -f {provision_peer.STAGING}"


def test_provision_rejects_invalid_shizuku_pkg(monkeypatch):
    monkeypatch.setattr(provision_peer, "SHIZUKU_PKG", "bad;pkg")
    with pytest.raises(ValueError, match="SHIZUKU_PKG"):
        provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False)


def test_set_target_reminder_unbrackets_ipv6_and_validates_resolved_target(monkeypatch):
    seen_hosts = []
    monkeypatch.setattr(
        provision_peer.adb,
        "alias_for_host",
        lambda host: (seen_hosts.append(host), "v6dev")[1],
    )
    monkeypatch.setattr(provision_peer.adb, "resolve_target", lambda alias: "USBSERIAL9" if alias == "v6dev" else alias)
    monkeypatch.setattr(
        provision_peer.adb, "run", lambda _cmd, **_kw: (_ for _ in ()).throw(AssertionError("unexpected connect"))
    )
    monkeypatch.setattr(provision_peer.adb, "adb", lambda _s, *_a, **_kw: Mock(stdout="OK"))

    provision_peer.set_target_reminder("[2001:db8::1]:5555")
    assert seen_hosts == ["2001:db8::1"]

    monkeypatch.setattr(provision_peer.adb, "resolve_target", lambda _alias: "bad;serial")
    with pytest.raises(ValueError, match="serial"):
        provision_peer.set_target_reminder("[2001:db8::1]:5555")


def test_sanitize_output_strips_ansi_controls_and_caps_length():
    dirty = (
        "\x1b[31mred\x1b[0m"
        "\x9b32mgreen\x9b0m"
        "\x1b]0;title\x07"
        "\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\"
        "\x9d0;c1osc\x9c"
        "\x1bP1$qdcs\x1b\\"
        "\x1bXsos\x1b\\"
        "\x1b^pm\x1b\\"
        "\x1b_apc\x1b\\"
        "\x90c1dcs\x9c"
        "\x1b(B\x1bc\x1b"
        "\x85\x00\x07\x08\t\r\n"
        "\u200b\u202e\ufeff\ud800\u2028\u2029"
        "ok\r\nline2"
    )
    cleaned = provision_peer._sanitize_output(dirty)
    assert cleaned == "redgreenlink\nok\nline2"
    assert provision_peer._sanitize_output("a\nb", preserve_newlines=False) == "ab"

    assert provision_peer._sanitize_output("\x1b]0;unterminated") == ""

    capped = provision_peer._sanitize_output("x" * 10000, max_len=128)
    assert len(capped) == 128
    assert capped.endswith("...[truncated]")


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("https://user:pass@example.com/path", "https://***@example.com/path"),
        ("https://token@example.com/repo", "https://***@example.com/repo"),
        ("postgres://dbu:dbp@db.internal:5432/mydb", "postgres://***@db.internal:5432/mydb"),
        ("https://user:pa/ss@example.com/path", "https://***@example.com/path"),
        ("https://user:pa/ss@example.com/@alice/post", "https://***@example.com/@alice/post"),
        ("https://user:p@ss/word@example.com/@alice/post", "https://***@example.com/@alice/post"),
        ("https://alice.smith:1234/secret@evil.com/path", "https://***@evil.com/path"),
        ("https://user:pa/@example.com/path", "https://***@example.com/path"),
        ("https://user:1234/ab@example.com/x", "https://***@example.com/x"),
        ("https://example.com/?next=https://u:p/w@evil.com/x", "https://example.com/?next=https://***@evil.com/x"),
        ("ht\u200btps://user:pa\x1b[0mss@example.com/path", "https://***@example.com/path"),
        ("https://example.com/@alice/post", "https://example.com/@alice/post"),
        ("https://example.com/users/@bob", "https://example.com/users/@bob"),
        ("https://example.com:8443/@alice/post", "https://example.com:8443/@alice/post"),
        ("https://example.com:8443/users/@alice.smith/post", "https://example.com:8443/users/@alice.smith/post"),
        ("http://localhost:8000/@alice/items", "http://localhost:8000/@alice/items"),
        ("https://unpkg.com/@scope/pkg@1.2.3/index.js", "https://unpkg.com/@scope/pkg@1.2.3/index.js"),
        ("https://example.com/path?email=alice@example.com", "https://example.com/path?email=alice@example.com"),
        ("https://example.com/a:b/@alice", "https://example.com/a:b/@alice"),
    ],
)
def test_sanitize_output_url_creds_and_at_user_paths(raw, expected):
    assert provision_peer._sanitize_output(raw) == expected


def test_show_and_trigger_start_sanitize_device_output(monkeypatch, capsys):
    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer.adb, "package_installed", lambda _s, p: p == provision_peer.DEFAULT_PKG)

    def fake_show_adb(_serial, *args, **_kwargs):
        cmd = args[1]
        if cmd.startswith("run-as "):
            return Mock(stdout="\x1b[31m\x1b[0m", stderr="")
        if cmd.startswith("cat "):
            return Mock(
                stdout='{"url":"https://u:p/w@example.com/x","handle":"https://example.com/@alice"}\u202e', stderr=""
            )
        return Mock(stdout="\x1b]0;spoof\x07" + "L" * 5000, stderr="")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_show_adb)
    assert provision_peer.show("USBSERIAL123") == 0
    out = capsys.readouterr().out
    assert "[filesDir]  (none)" in out
    assert "https://***@example.com/x" in out
    assert "https://example.com/@alice" in out
    assert "u:p/w" not in out
    assert "\x1b" not in out
    assert "\u202e" not in out
    assert "...[truncated]" in out

    monkeypatch.setattr(
        provision_peer.adb,
        "adb",
        lambda _s, *_a, **_kw: Mock(returncode=1, stdout="", stderr="\x1b[31m\x00"),
    )
    assert provision_peer.trigger_start("USBSERIAL123") == 1
    assert capsys.readouterr().err == "am broadcast failed\n"


@pytest.mark.parametrize(
    "exc,expected_rc,expected_substr",
    [
        (KeyboardInterrupt(), 130, "interrupted"),
        (ValueError("bad \x1b[31minput"), 2, "bad input"),
        (subprocess.TimeoutExpired(cmd="adb https://u:p@example.com", timeout=5), 1, "timed out"),
        (OSError("adb missing"), 1, "adb missing"),
    ],
)
def test_main_handles_errors_without_tracebacks(monkeypatch, capsys, exc, expected_rc, expected_substr):
    monkeypatch.setattr(provision_peer.adb, "resolve_target", lambda _p: (_ for _ in ()).throw(exc))
    rc = provision_peer.main(["hd8", "100.124.55.39:5555"])
    assert rc == expected_rc
    err = capsys.readouterr().err
    assert expected_substr in err
    assert "Traceback" not in err
    assert "\x1b" not in err
    assert "u:p" not in err


def test_main_rejects_leading_dash_and_invalid_target_with_show(capsys):
    assert provision_peer.main(["--", "-evil", "100.124.55.39:5555"]) == 2
    assert "invalid peer" in capsys.readouterr().err
    assert provision_peer.main(["--show", "hd8", "100.124.55.39:99999"]) == 2
    assert "invalid target" in capsys.readouterr().err


def test_provision_cleanup_error_does_not_mask_primary_timeout(monkeypatch):
    cmds = []
    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer.adb, "package_installed", lambda _s, p: p == provision_peer.DEFAULT_PKG)

    def fake_adb(_serial, *args, **_kwargs):
        cmd = args[1]
        cmds.append(cmd)
        if cmd.startswith("run-as "):
            raise subprocess.TimeoutExpired(cmd="adb", timeout=120)
        if cmd.startswith("rm -f "):
            raise OSError("device disconnected")
        return Mock(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)
    with pytest.raises(subprocess.TimeoutExpired):
        provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False)
    assert cmds[-1] == f"rm -f {provision_peer.STAGING}"


def test_main_start_without_targets_uses_unquoted_safe_tokens(monkeypatch, capsys):
    cmds = []
    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer.adb, "resolve_target", lambda alias: "USBSERIAL123" if alias == "hd8" else alias)
    monkeypatch.setattr(provision_peer.adb, "package_installed", lambda _s, p: p == provision_peer.DEFAULT_PKG)

    def fake_adb(_serial, *args, **_kwargs):
        cmds.append(args[1])
        return Mock(returncode=0, stdout="Broadcast completed: result=0", stderr="")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)
    assert provision_peer.main(["--start", "hd8"]) == 0
    assert cmds == [
        f"am broadcast -a {provision_peer.PEER_START_ACTION} "
        f"-n {provision_peer.DEFAULT_PKG}/{provision_peer.PEER_START_RECEIVER}"
    ]
    assert "peer-start triggered on USBSERIAL123" in capsys.readouterr().out


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("https://user:pa/ss@my_host.internal/x", "https://***@my_host.internal/x"),
        ("https://u:p@a.test/x,https://u:p@b.test/y", "https://***@a.test/x,https://***@b.test/y"),
        ("https://a.test/x;https://u:p@b.test/y", "https://a.test/x;https://***@b.test/y"),
        (
            "https://u:p@a.test/x,https://u2:p2@b.test/y;https://u3:p3@c.test/z",
            "https://***@a.test/x,https://***@b.test/y;https://***@c.test/z",
        ),
        ("https://user:pa,ss@a.test/x", "https://***@a.test/x"),
        (
            "https://a.test/x?token=SECRET,https://u:p@b.test/y?access_token=TOK2",
            "https://a.test/x?token=***,https://***@b.test/y?access_token=***",
        ),
        ("https://example.com/proxy/https://u:p/w@evil.com/x", "https://example.com/proxy/https://***@evil.com/x"),
        (
            "https://example.com:8443/proxy/https://u:p/w@evil.com/x",
            "https://example.com:8443/proxy/https://***@evil.com/x",
        ),
        (
            "https://outer:pw@example.com/proxy/https://inner:pw2@evil.com/x",
            "https://***@example.com/proxy/https://***@evil.com/x",
        ),
        ("https://example.com/go_https://user:pass@evil.com/x", "https://example.com/go_https://***@evil.com/x"),
        (
            "https://example.com/proxy/https://u:p/w@evil.com/x?token=SECRET",
            "https://example.com/proxy/https://***@evil.com/x?token=***",
        ),
        (
            "https://example.com/?token=SECRET&next=https://u:p@evil.com/x",
            "https://example.com/?token=***&next=https://***@evil.com/x",
        ),
        ("foo_https://user:pass@example.com/x", "foo_https://***@example.com/x"),
        ("https://user:p`s@example.com/x", "https://***@example.com/x"),
        ("https://alice.smith:1234/@evil.com/path", "https://***@evil.com/path"),
        ("https://alice/secret@evil.com/path", "https://***@evil.com/path"),
        ("https://alice/@evil.com/path", "https://***@evil.com/path"),
        ("https://alice/secret@my_host.internal/path", "https://***@my_host.internal/path"),
        ("https://user:080/@evil.com/path", "https://***@evil.com/path"),
        ("https://alice.smith:08080/@evil.com/path", "https://***@evil.com/path"),
        ("https://user:080/@alice/path", "https://***@alice/path"),
        ("https://user:p/w@evil.com:080/path", "https://***@evil.com:080/path"),
        ("https://example.com/x?token=SECRET", "https://example.com/x?token=***"),
        ("https://example.com/x?access_token=S1&ok=1", "https://example.com/x?access_token=***&ok=1"),
        (
            "https://example.com/x?refresh_token=R1&client_secret=C1&api_key=K1",
            "https://example.com/x?refresh_token=***&client_secret=***&api_key=***",
        ),
        (
            "https://example.com/x#access_token=FRAGTOK&token_type=bearer",
            "https://example.com/x#access_token=***&token_type=bearer",
        ),
        ("https://example.com/x?password=a,b;c", "https://example.com/x?password=***"),
        ("https://example.com/x?my_token=keep", "https://example.com/x?my_token=keep"),
        ("https://[::1]:8080/@alice/repo", "https://[::1]:8080/@alice/repo"),
        ("https://intranet:8080/@alice/repo", "https://intranet:8080/@alice/repo"),
        ("https://intranet/users/@bob", "https://intranet/users/@bob"),
        ("https://my_host.internal/users/@bob", "https://my_host.internal/users/@bob"),
    ],
)
def test_sanitize_output_url_scrubbing_regressions(raw, expected):
    assert provision_peer._sanitize_output(raw) == expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, ""),
        (b"\x1b[31mhi\xff https://u:p@example.com/a\x1b[0m", "hi\ufffd https://***@example.com/a"),
        (bytearray(b"ok\x1b7"), "ok"),
        (123, "123"),
        (ValueError("err https://u:p@example.com/x"), "err https://***@example.com/x"),
        ("\x1b[123", ""),
        ("\x9b123", ""),
        ("\x1b[123\nok", "\nok"),
        ("\x1b7", ""),
        ("\x1b 0", ""),
        ("\x1b 0b", "b"),
        ("\x1b   ", ""),
    ],
)
def test_sanitize_output_non_str_and_ansi_fragments(raw, expected):
    assert provision_peer._sanitize_output(raw) == expected


@pytest.mark.parametrize(
    "cleanup_exc",
    [
        OSError("disconnect"),
        subprocess.SubprocessError("adb err"),
        RuntimeError("unexpected cleanup failure"),
    ],
)
def test_provision_suppresses_expected_cleanup_errors_without_primary_exception(monkeypatch, cleanup_exc):
    cmds = []
    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer.adb, "package_installed", lambda _s, p: p == provision_peer.DEFAULT_PKG)

    def fake_adb(_serial, *args, **_kwargs):
        cmd = args[1]
        cmds.append(cmd)
        if cmd.startswith("rm -f "):
            raise cleanup_exc
        return Mock(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)
    assert provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False) == 0
    assert cmds[-1] == f"rm -f {provision_peer.STAGING}"


def test_provision_propagates_keyboard_interrupt_in_cleanup_without_primary_exception(monkeypatch):
    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer.adb, "package_installed", lambda _s, p: p == provision_peer.DEFAULT_PKG)

    def fake_adb(_serial, *args, **_kwargs):
        if args[1].startswith("rm -f "):
            raise KeyboardInterrupt()
        return Mock(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)
    with pytest.raises(KeyboardInterrupt):
        provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False)


@pytest.mark.parametrize(
    "cleanup_exc",
    [
        RuntimeError("cleanup crash"),
        subprocess.SubprocessError("cleanup subprocess crash"),
        KeyboardInterrupt(),
    ],
)
def test_provision_cleanup_never_masks_primary_exception(monkeypatch, cleanup_exc):
    monkeypatch.setattr(provision_peer, "PKG_OVERRIDE", None)
    monkeypatch.setattr(provision_peer.adb, "package_installed", lambda _s, p: p == provision_peer.DEFAULT_PKG)

    def fake_adb(_serial, *args, **_kwargs):
        cmd = args[1]
        if cmd.startswith("run-as "):
            raise RuntimeError("primary failure")
        if cmd.startswith("rm -f "):
            raise cleanup_exc
        return Mock(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(provision_peer.adb, "adb", fake_adb)
    with pytest.raises(RuntimeError, match="primary failure"):
        provision_peer.provision("USBSERIAL123", ["100.124.55.39:5555"], remind=False)


def test_validation_helpers_reject_str_subclasses():
    class StrSub(str):
        pass

    for validator, sample in [
        (provision_peer._validate_pkg, StrSub("org.stayturgid.agent")),
        (provision_peer._validate_target, StrSub("100.124.55.39:5555")),
        (provision_peer._validate_peer, StrSub("hd8")),
        (provision_peer._validate_serial, StrSub("USBSERIAL123")),
    ]:
        with pytest.raises(ValueError, match="non-empty string"):
            validator(sample)


def test_sanitize_output_oversized_bytes_caps_cleanly():
    capped = provision_peer._sanitize_output(b"x" * 300_000, max_len=128)
    assert len(capped) == 128
    assert capped.endswith("...[truncated]")
