import os
import shlex
import subprocess
from types import SimpleNamespace
from unittest import mock

import pytest

from control.lib.firerpa_consent import (
    _MAX_LOG_LEN,
    _MAX_SUMMARY_LEN,
    _OSASCRIPT_TIMEOUT_SEC,
    LOG_NAME,
    HealSession,
    _escape_applescript,
    _log,
    check_consent,
)
from control.lib.site_logging import WARNING


@pytest.fixture
def mock_device():
    device = mock.Mock()
    return device


def test_heal_session_notifications(mock_device):
    session = HealSession(mock_device, "s24")
    session.add_action("restart_sshd")
    session.add_action("restart_shizuku")

    # Should have called termux-notification twice
    assert mock_device.execute_script.call_count == 2

    with mock.patch("subprocess.run") as mock_run:
        session.close()
        # Should remove notification
        assert mock_device.execute_script.call_count == 3
        # Should send one Hermes notice (no macOS notification)
        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]
        # HealSession.close() calls hermes_notify.notify() with no explicit
        # route, so it resolves the default "stayturgid.control" route (the
        # Watch topic, 44132) -- not the apk-updates/Pings route (44130).
        assert args[1:4] == ["send", "-t", "telegram:838808636:44132"]
        assert "healed s24: restart_sshd, restart_shizuku (2 actions)" in args[-1]


@pytest.mark.asyncio
async def test_check_consent_env_skip():
    with mock.patch.dict(os.environ, {"STAYTURGID_FIRERPA_HEAL_NOCONSENT": "1"}):
        assert await check_consent("test") is True

    with mock.patch.dict(os.environ, {"STAYTURGID_FIRERPA_HEAL_QUIET": "1"}):
        assert await check_consent("test") is True


@pytest.mark.asyncio
async def test_check_consent_osascript_proceed():
    mock_run = mock.Mock()
    mock_run.stdout = "proceed"
    with mock.patch.dict(os.environ, clear=True), mock.patch("subprocess.run", return_value=mock_run):
        assert await check_consent("test") is True


@pytest.mark.asyncio
async def test_check_consent_osascript_refuse():
    mock_run = mock.Mock()
    mock_run.stdout = "refuse"
    with mock.patch.dict(os.environ, clear=True), mock.patch("subprocess.run", return_value=mock_run):
        assert await check_consent("test") is False


@pytest.mark.asyncio
async def test_check_consent_elicitation():
    mock_context = mock.AsyncMock()

    mock_result = mock.Mock()
    mock_result.action = "accept"
    mock_result.data.consent = "proceed"
    mock_context.elicit.return_value = mock_result

    with mock.patch.dict(os.environ, clear=True):
        assert await check_consent("test", mock_context) is True


@pytest.mark.asyncio
async def test_check_consent_elicitation_refuse():
    mock_context = mock.AsyncMock()

    # Test accept with refuse data
    mock_result = mock.Mock()
    mock_result.action = "accept"
    mock_result.data.consent = "refuse"
    mock_context.elicit.return_value = mock_result

    with mock.patch.dict(os.environ, clear=True):
        assert await check_consent("test", mock_context) is False

    # Test decline action
    mock_result = mock.Mock()
    mock_result.action = "decline"
    mock_context.elicit.return_value = mock_result

    with mock.patch.dict(os.environ, clear=True):
        assert await check_consent("test", mock_context) is False

    # Test cancel action
    mock_result = mock.Mock()
    mock_result.action = "cancel"
    mock_context.elicit.return_value = mock_result

    with mock.patch.dict(os.environ, clear=True):
        assert await check_consent("test", mock_context) is False


def test_heal_session_shell_injection_safely_quoted(mock_device):
    alias = "s24'; id; echo '\r\n\x00\x1b\x7f\x85"
    action = "restart'; rm -rf /; '\t\x07\x9f"
    session = HealSession(mock_device, alias)

    with mock.patch("control.lib.firerpa_consent.time.strftime", return_value="12:34"):
        session.add_action(action)

    cmd = mock_device.execute_script.call_args[0][0]
    expected_alias = "s24'; id; echo '  "
    expected_action = "restart'; rm -rf /; ' "
    expected_msg = f"stayturgid heal {expected_alias}: {expected_action} (12:34)"
    assert (
        cmd
        == f"termux-notification --id stayturgid-firerpa-heal --title 'FIRERPA Heal' --content {shlex.quote(expected_msg)}"
    )
    assert shlex.split(cmd) == [
        "termux-notification",
        "--id",
        "stayturgid-firerpa-heal",
        "--title",
        "FIRERPA Heal",
        "--content",
        expected_msg,
    ]
    for ch in ("\r", "\n", "\t", "\x00", "\x07", "\x1b", "\x7f", "\x85", "\x9f"):
        assert ch not in expected_msg

    with mock.patch("control.lib.firerpa_consent.hermes_notify.notify") as mock_notify:
        session.close()
    mock_notify.assert_called_once_with("FIRERPA Heal", f"healed {expected_alias}: {expected_action} (1 actions)")


def test_heal_session_close_catches_hermes_notify_exception(mock_device):
    session = HealSession(mock_device, "s24\r\n")
    session.add_action("restart_sshd")

    with (
        mock.patch("control.lib.firerpa_consent.hermes_notify.notify", side_effect=RuntimeError("notify down")),
        mock.patch("control.lib.firerpa_consent._log") as mock_log,
    ):
        session.close()

    mock_log.assert_called_once()
    level, message = mock_log.call_args[0]
    assert level == WARNING
    assert "Failed to send Hermes heal notification for s24  : notify down" == message


def test_escape_applescript_sanitizes_and_escapes():
    raw = 'a\\b"c\rd\ne\tf\x00g\x1bh\x7fi\x80j\x9fk'
    assert _escape_applescript(raw) == 'a\\\\b\\"c d e fghijk'

    # Truncation happens before escaping, so backslashes never end up dangling.
    escaped_long = _escape_applescript("\\" * (_MAX_SUMMARY_LEN + 50))
    assert escaped_long == "\\\\" * _MAX_SUMMARY_LEN


def test_log_strips_control_chars_and_truncates():
    with mock.patch("control.lib.firerpa_consent.log") as mock_site_log:
        _log(WARNING, "line1\r\nline2\t\x00\x1b\x7f\x85\x9fend")
    mock_site_log.assert_called_once_with(LOG_NAME, WARNING, "line1  line2 end")

    with mock.patch("control.lib.firerpa_consent.log") as mock_site_log:
        _log(WARNING, "x" * (_MAX_LOG_LEN + 100))
    assert len(mock_site_log.call_args[0][2]) == _MAX_LOG_LEN


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "elicit_result",
    [
        SimpleNamespace(action="accept", data=SimpleNamespace(consent="")),
        SimpleNamespace(action="accept", data=SimpleNamespace(consent="maybe")),
        SimpleNamespace(action="accept", data=SimpleNamespace(consent=None)),
        SimpleNamespace(action="accept", data=SimpleNamespace(consent=123)),
        SimpleNamespace(action="accept", data=SimpleNamespace(consent=True)),
        SimpleNamespace(action="accept", data=None),
        SimpleNamespace(action="accept"),
        SimpleNamespace(),
    ],
)
async def test_check_consent_elicitation_fail_closed(elicit_result):
    mock_context = mock.AsyncMock()
    mock_context.elicit.return_value = elicit_result

    with (
        mock.patch.dict(os.environ, clear=True),
        mock.patch("subprocess.run") as mock_run,
        mock.patch("control.lib.firerpa_consent._log") as mock_log,
    ):
        assert await check_consent("heal\r\n\x00device", mock_context) is False

    prompt = mock_context.elicit.call_args[0][0]
    assert "\r" not in prompt
    assert "\n" not in prompt
    assert "\x00" not in prompt
    assert "heal  device" in prompt
    mock_run.assert_not_called()
    if not hasattr(elicit_result, "action"):
        mock_log.assert_called_once_with(WARNING, "MCP Elicitation returned malformed response without action")


@pytest.mark.asyncio
async def test_check_consent_elicitation_accepts_padded_proceed():
    mock_context = mock.AsyncMock()
    mock_context.elicit.return_value = SimpleNamespace(action="accept", data=SimpleNamespace(consent=" PROCEED "))

    with mock.patch.dict(os.environ, clear=True), mock.patch("subprocess.run") as mock_run:
        assert await check_consent("test", mock_context) is True
    mock_run.assert_not_called()


@pytest.mark.asyncio
async def test_check_consent_elicitation_exception_falls_through_to_osascript():
    mock_context = mock.AsyncMock()
    mock_context.elicit.side_effect = RuntimeError("unsupported")
    proc = subprocess.CompletedProcess(["osascript"], returncode=0, stdout="proceed\n", stderr="")

    with (
        mock.patch.dict(os.environ, clear=True),
        mock.patch("subprocess.run", return_value=proc) as mock_run,
        mock.patch("control.lib.firerpa_consent._log") as mock_log,
    ):
        assert await check_consent("test", mock_context) is True

    mock_run.assert_called_once()
    mock_log.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "proc_result",
    [
        subprocess.CompletedProcess(["osascript"], returncode=1, stdout="proceed", stderr="err"),
        subprocess.CompletedProcess(["osascript"], returncode=0, stdout="", stderr=""),
        subprocess.CompletedProcess(["osascript"], returncode=0, stdout="error", stderr=""),
        mock.Mock(returncode=0, stdout=b"proceed"),
        mock.Mock(returncode=0, stdout=None),
    ],
)
async def test_check_consent_osascript_fail_closed_results(proc_result):
    with mock.patch.dict(os.environ, clear=True), mock.patch("subprocess.run", return_value=proc_result) as mock_run:
        assert await check_consent("test") is False

    kwargs = mock_run.call_args.kwargs
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["timeout"] == _OSASCRIPT_TIMEOUT_SEC
    assert kwargs["capture_output"] is True
    assert kwargs["text"] is True
    assert kwargs["check"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc",
    [
        FileNotFoundError("osascript not found"),
        subprocess.TimeoutExpired(["osascript"], _OSASCRIPT_TIMEOUT_SEC),
        ValueError("invalid"),
    ],
)
async def test_check_consent_osascript_exceptions_fail_closed(exc):
    with (
        mock.patch.dict(os.environ, clear=True),
        mock.patch("subprocess.run", side_effect=exc) as mock_run,
        mock.patch("control.lib.firerpa_consent._log") as mock_log,
    ):
        assert await check_consent("test") is False

    kwargs = mock_run.call_args.kwargs
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["timeout"] == _OSASCRIPT_TIMEOUT_SEC
    mock_log.assert_called_once()
    assert mock_log.call_args[0][0] == WARNING
