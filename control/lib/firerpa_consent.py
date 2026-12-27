from __future__ import annotations

import os
import shlex
import subprocess
import time
from typing import Any

from mcp.server.mcpserver import Context
from pydantic import BaseModel, Field

from control.lib import hermes_notify
from control.lib.site_logging import WARNING, log

FIRERPA_HEAL_COUNTDOWN_SEC = 10
LOG_NAME = "firerpa-consent.log"
_MAX_SUMMARY_LEN = 300
_MAX_LOG_LEN = 500
_OSASCRIPT_TIMEOUT_SEC = FIRERPA_HEAL_COUNTDOWN_SEC + 5


def _sanitize_text(value: object, max_len: int = _MAX_SUMMARY_LEN) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = "".join(c for c in text if not (ord(c) < 32 or 0x7F <= ord(c) <= 0x9F))
    return cleaned[:max_len]


def _log(level: int, msg: str) -> None:
    # This module runs inside the MCP server's stdio transport, where
    # stdout is the JSON-RPC protocol channel — never print diagnostics
    # there, the log file is the only sink.
    log(LOG_NAME, level, _sanitize_text(msg, max_len=_MAX_LOG_LEN))


class ConsentSchema(BaseModel):
    consent: str = Field(
        description="Action consent: type 'proceed' to allow, 'refuse' to abort.",
        default="refuse",
    )


def _escape_applescript(s: str) -> str:
    return _sanitize_text(s, max_len=_MAX_SUMMARY_LEN).replace("\\", "\\\\").replace('"', '\\"')


class HealSession:
    def __init__(self, device: Any, alias: str) -> None:
        self.device = device
        self.alias = alias
        self.actions: list[str] = []

    def add_action(self, action: str) -> None:
        self.actions.append(action)
        self.update_notifications()

    def update_notifications(self) -> None:
        now = time.strftime("%H:%M")
        alias = _sanitize_text(self.alias)
        actions = [_sanitize_text(a) for a in self.actions]
        summary = " · ".join(actions)
        msg = f"stayturgid heal {alias}: {summary} ({now})"
        cmd = f"termux-notification --id stayturgid-firerpa-heal --title 'FIRERPA Heal' --content {shlex.quote(msg)}"
        try:
            self.device.execute_script(cmd, timeout=5)
        except Exception as e:
            _log(WARNING, f"Failed to update device notification for {alias}: {e}")

    def close(self) -> None:
        alias = _sanitize_text(self.alias)
        try:
            self.device.execute_script("termux-notification-remove stayturgid-firerpa-heal", timeout=5)
        except Exception as e:
            _log(WARNING, f"Failed to remove device notification for {alias}: {e}")

        if self.actions:
            actions = [_sanitize_text(a) for a in self.actions]
            try:
                hermes_notify.notify("FIRERPA Heal", f"healed {alias}: {', '.join(actions)} ({len(actions)} actions)")
            except Exception as e:
                _log(WARNING, f"Failed to send Hermes heal notification for {alias}: {e}")


async def check_consent(action_summary: str, context: Context | None = None) -> bool:
    if os.environ.get("STAYTURGID_FIRERPA_HEAL_NOCONSENT") == "1":
        return True

    if os.environ.get("STAYTURGID_FIRERPA_HEAL_QUIET") == "1":
        return True

    safe_summary = _sanitize_text(action_summary)

    # Try MCP Elicitation if supported
    if context:
        try:
            elicit_res = await context.elicit(
                f"A mutating heal tool has been requested: {safe_summary}. Type 'proceed' or 'refuse'.",
                ConsentSchema,
            )
            if hasattr(elicit_res, "action"):
                if elicit_res.action == "accept":
                    consent_val = getattr(getattr(elicit_res, "data", None), "consent", None)
                    return isinstance(consent_val, str) and consent_val.strip().lower() == "proceed"
                return False
            _log(WARNING, "MCP Elicitation returned malformed response without action")
            return False
        except Exception as e:
            _log(WARNING, f"MCP Elicitation failed or unsupported: {e}")
            # Fall through to osascript below.

    # Fallback to osascript
    action_summary_escaped = _escape_applescript(action_summary)
    script = f"""
    try
        display dialog "A mutating heal tool has been requested: {action_summary_escaped}." buttons {{"Refuse", "Proceed now"}} default button "Proceed now" giving up after {FIRERPA_HEAL_COUNTDOWN_SEC}
        set res to button returned of result
        if res is "Refuse" then
            return "refuse"
        else
            return "proceed"
        end if
    on error
        return "refuse"
    end try
    """
    try:
        res = subprocess.run(
            ["osascript", "-e", script],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=_OSASCRIPT_TIMEOUT_SEC,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError) as e:
        _log(WARNING, f"osascript consent prompt failed: {e}")
        return False
    if isinstance(res.returncode, int) and not isinstance(res.returncode, bool) and res.returncode != 0:
        _log(WARNING, f"osascript consent prompt exited with status {res.returncode}")
        return False
    out = res.stdout.strip().lower() if isinstance(res.stdout, str) else ""
    return out == "proceed"
