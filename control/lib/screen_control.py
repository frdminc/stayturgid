#!/usr/bin/env python3
"""Mandatory screen-control session for Mac-side UI automation.

All stayturgid Mac scripts that send input events (tap, swipe, keyevent) must
run inside ScreenControlSession. The session:

  1. Clears PiP / floating overlays that can steal taps (dumpsys + dismiss).
  2. Locks natural **portrait** (auto-rotate off) as a standing device
     baseline — not restored on exit; see "Portrait lock" below.
  3. Requests consent on-device (agent-presence request-screen).
  4. Turns on accessibility display inversion (Mac adb — authoritative).
  5. Starts the on-device presence indicator (torch, notification via SSH).
  6. Refuses further input if inversion is off (fail closed).
  7. On exit (batch endpoint): best-effort restore of the foreground
     activity that was showing when the session started, then inversion
     off + presence off.

Portrait lock is intentionally NOT restored on exit: a session-scoped
save/restore raced with manual rotation-lock changes made while a session
was active (or by any concurrent session), silently reverting an operator's
own lock shortly after they set it. Portrait-locked is the standing baseline
for every fleet device once any automation has touched it; if a device
needs auto-rotate, unlock it manually and no automation session will
re-lock it (sessions only ever assert portrait, never read/restore a prior
preference).

Raw `adb shell input …` outside this wrapper can still bypass the policy;
project scripts must not do that.

STAYTURGID_SKIP_PRESENCE=1 (debug only): skips consent countdown and
torch/notification lease, but **still enables display inversion** and
**still refuses input when inversion is off**. Never use it to hide active
UI work on a phone a human is watching.

STAYTURGID_PRESENCE_QUIET=1 (scheduled audits): keeps inversion + lease, but
skips torch, vibrate, consent dialog, and presence notifications. Prefer this
over SKIP_PRESENCE for overnight GUI jobs.
"""

import math
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import unicodedata

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "control", "lib"))
import device_screen_lease as dsl
import stayturgid_device as dev
import ui_clearance as uc

INPUT_PREFIXES = ("input",)
INVERSION_KEY = "accessibility_display_inversion_enabled"
ADB_KEYBOARD = "com.github.uiautomator/.AdbKeyboard"
# Fleet layout deploys presence scripts under ~/.stayturgid/bin/ (not ~/).
PRESENCE_SCRIPT = "~/.stayturgid/bin/stayturgid_agent_presence.py"
# Pre-OPTIONS-62 deploy path (removed from deploy list; still tried as fallback).
PRESENCE_SCRIPT_LEGACY = "~/.stayturgid/bin/agent-presence.sh"
# Re-assert inversion + extend presence lease during long held batches
# (gaps between dependent UI steps where we are not tapping).
HOLD_KEEPALIVE_SEC = 45
# Portrait lock while the session holds the glass (user_rotation degrees).
PORTRAIT_USER_ROTATION = 0
_ROTATION_KEYS = ("accelerometer_rotation", "user_rotation")

_MAX_SUBPROCESS_TIMEOUT_SEC = 86400.0
_UNSAFE_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_URL_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^\s<>\"'()]+)")
_URL_TRAILING_PUNCT = ".,;:!?"
_URL_HOST_PORT_RE = re.compile(r"\A(?:\[[^\]]+\]|[^:/\s]+):\d+/")
_URL_QUALIFIED_HOST_PORT_RE = re.compile(r"(?i)\A(?:\[[^\]]+\]|localhost|[^:/\s.]+(?:\.[^:/\s.]+)+):([1-9]\d{0,4})/")
_URL_AT_HOST_RE = re.compile(
    r"(?i)\A/@(?:\[[^\]]+\]|localhost|[^:/\s.]+(?:\.[^:/\s.]+)+(?::[1-9]\d{0,4})?|[^:/\s]+:[1-9]\d{0,4})(?:/|\Z)"
)
_URL_NON_RFC_USERINFO_RE = re.compile(r"\A[^/@\s]+:[^@\s]+@(?=\[[^\]]+\]|[^/@\s]+)")
_URL_NON_RFC_MULTI_AT_USERINFO_RE = re.compile(r"\A[^/@\s]+:\S+@(?=\[[^\]]+\]|[^/@\s]+)")
_PRESENCE_ACTION_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
_ANDROID_COMPONENT_RE = re.compile(
    r"\A(?!.*\.\.)[A-Za-z0-9_.]+/\.?[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*(?:\$[A-Za-z0-9_]+)*\Z"
)
_ENV_ASSIGN_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_SPLIT_RE = re.compile(r"[;&|\n\r()`{}]+")
_EMPTY_BRACES_RE = re.compile(r"(?<!\S)\{\}(?!\S)")
_AMP_REDIR_RE = re.compile(r"\d*(?:>&|<&)(?:\d+|-)|&>>?\s*[^\s;&|\n\r()`{}]+")
_REDIR_ONLY_RE = re.compile(r"\A\d*(?:<<-|<<|<>|>>|>&|<&|>\|?|<)\Z")
_REDIR_FULL_RE = re.compile(r"\A\d*(?:<<-|<<|<>|>>|>&|<&|>\|?|<)\S+\Z")
_REDIR_ATTACH_SPLIT_RE = re.compile(r"[<>]")
_ENV_SPLIT_UNSAFE_ESCAPES = ("\\_", "\\s", "\\t", "\\n", "\\r", "\\v", "\\f", "\\$", "\\#", "\\c")
_ENV_VALUE_OPTS = frozenset({"-u", "-C", "--unset", "--chdir"})
_ENV_VALUE_SHORT_CHARS = frozenset({"u", "C"})
_SU_VALUE_OPTS = frozenset({"-s", "-g", "-G", "-u", "--shell", "--group", "--supp-group", "--user"})
_SU_VALUE_SHORT_CHARS = frozenset({"s", "g", "G", "u"})
_TIMEOUT_VALUE_OPTS = frozenset({"-k", "-s", "--kill-after", "--signal"})
_TIMEOUT_VALUE_SHORT_CHARS = frozenset({"k", "s"})
_NICE_VALUE_OPTS = frozenset({"-n", "--adjustment"})
_NICE_VALUE_SHORT_CHARS = frozenset({"n"})
_CHRT_VALUE_OPTS = frozenset({"-T", "-P", "-D", "--sched-runtime", "--sched-deadline", "--sched-period"})
_CHRT_VALUE_SHORT_CHARS = frozenset({"T", "P", "D"})
_IONICE_VALUE_OPTS = frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"})
_IONICE_VALUE_SHORT_CHARS = frozenset({"c", "n", "p", "P", "u"})
_FLOCK_VALUE_OPTS = frozenset({"-w", "-E", "--wait", "--timeout", "--conflict-exit-code"})
_FLOCK_VALUE_SHORT_CHARS = frozenset({"w", "E"})
_STDBUF_VALUE_OPTS = frozenset({"-i", "-o", "-e", "--input", "--output", "--error"})
_STDBUF_VALUE_SHORT_CHARS = frozenset({"i", "o", "e"})
_EXEC_VALUE_OPTS = frozenset({"-a"})
_EXEC_VALUE_SHORT_CHARS = frozenset({"a"})
_XARGS_VALUE_OPTS = frozenset(
    {
        "-n",
        "-L",
        "-P",
        "-s",
        "-E",
        "-I",
        "-d",
        "-a",
        "-R",
        "--max-args",
        "--max-lines",
        "--max-procs",
        "--max-chars",
        "--delimiter",
        "--arg-file",
        "--process-slot-var",
    }
)
_XARGS_OPTIONAL_VALUE_OPTS = frozenset({"--eof", "--replace"})
_XARGS_VALUE_SHORT_CHARS = frozenset({"n", "L", "P", "s", "E", "I", "d", "a", "R"})
_SUDO_VALUE_OPTS = frozenset(
    {
        "-u",
        "-g",
        "-C",
        "-D",
        "-h",
        "-p",
        "-r",
        "-t",
        "-T",
        "-U",
        "-R",
        "-a",
        "-c",
        "--user",
        "--group",
        "--close-from",
        "--chdir",
        "--host",
        "--prompt",
        "--role",
        "--type",
        "--command-timeout",
        "--other-user",
        "--chroot",
        "--auth-type",
        "--login-class",
    }
)
_SUDO_VALUE_SHORT_CHARS = frozenset({"u", "g", "C", "D", "h", "p", "r", "t", "T", "U", "R", "a", "c"})
_POSIX_SHELLS = frozenset({"sh", "ash", "bash", "dash", "ksh", "mksh", "zsh"})
_COMPOUND_START_KEYWORDS = frozenset({"if", "while", "until", "elif"})
_COMPOUND_CLAUSE_KEYWORDS = frozenset({"then", "do", "elif", "else", "fi", "done"})
_SHELL_WRAPPERS = frozenset(
    {
        "sh",
        "ash",
        "bash",
        "dash",
        "ksh",
        "mksh",
        "zsh",
        "su",
        "sudo",
        "exec",
        "eval",
        "env",
        "command",
        "builtin",
        "coproc",
        "nohup",
        "busybox",
        "toybox",
        "cmd",
        "xargs",
        "setsid",
        "time",
        "timeout",
        "nice",
        "chrt",
        "ionice",
        "taskset",
        "flock",
        "stdbuf",
        "if",
        "while",
        "until",
        "elif",
        "then",
        "do",
        "else",
    }
)


# pkg/activity from dumpsys window / activity lines.
_FOCUS_COMPONENT_RE = re.compile(
    r"(?:mCurrentFocus|mFocusedApp|mResumedActivity|topResumedActivity)"
    r".*?\b([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/([A-Za-z0-9_$.]+)"
)
# Packages where HOME is a better restore than restarting the activity.
_LAUNCHER_OR_IDLE_PKGS = frozenset(
    {
        "com.sec.android.app.launcher",
        "com.google.android.apps.nexuslauncher",
        "com.android.launcher3",
        "com.android.systemui",
        "com.samsung.android.app.aodservice",
        "com.amazon.firelauncher",
        "com.amazon.alerter",
    }
)


class ScreenControlError(RuntimeError):
    pass


def _has_unsafe_text_chars(text: str) -> bool:
    return any(unicodedata.category(ch) in _UNSAFE_TEXT_CATEGORIES for ch in text)


def _scrub_url_match(match: re.Match[str]) -> str:
    scheme = match.group(1)
    raw = match.group(2)
    trimmed = raw.rstrip(_URL_TRAILING_PUNCT)
    suffix = raw[len(trimmed) :]
    body = re.split(r"[?#]", trimmed, maxsplit=1)[0]
    first_slash = body.find("/")
    authority = body if first_slash < 0 else body[:first_slash]
    path = "" if first_slash < 0 else body[first_slash:]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    elif ":" in authority and "@" in path:
        is_host_port = bool(_URL_HOST_PORT_RE.match(body))
        qual_match = _URL_QUALIFIED_HOST_PORT_RE.match(body)
        is_qualified_host_port = qual_match is not None and 1 <= int(qual_match.group(1)) <= 65535
        after_colon = body.split(":", 1)[1]
        before_at = after_colon.split("@", 1)[0]
        has_extra_slash = "/" in before_at.split("/", 1)[1] if "/" in before_at else False
        is_at_host = bool(_URL_AT_HOST_RE.match(path))
        if not (
            (
                is_host_port
                and path.startswith("/@")
                and not has_extra_slash
                and path.count("@") == 1
                and (is_qualified_host_port or not is_at_host)
            )
            or (is_qualified_host_port and has_extra_slash)
        ):
            userinfo_re = _URL_NON_RFC_USERINFO_RE
            if not is_qualified_host_port and path.count("@") > 1:
                userinfo_re = _URL_NON_RFC_MULTI_AT_USERINFO_RE
            m = userinfo_re.match(body)
            if m:
                rest = body[m.end() :]
                rest_slash = rest.find("/")
                authority = rest if rest_slash < 0 else rest[:rest_slash]
                path = "" if rest_slash < 0 else rest[rest_slash:]
    return scheme + authority + path + suffix


def _strip_unsafe_text_chars(text: str) -> str:
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _URL_RE.sub(_scrub_url_match, cleaned)
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned)
    return "".join(ch for ch in cleaned if unicodedata.category(ch) not in _UNSAFE_TEXT_CATEGORIES).strip()


def _is_valid_token(value: object) -> bool:
    """True for non-empty str without leading '-', whitespace, NUL, or control/bidi chars."""
    if not isinstance(value, str) or not value or value.startswith("-"):
        return False
    if _has_unsafe_text_chars(value):
        return False
    return not any(ch.isspace() for ch in value)


def _is_valid_android_component(component: object) -> bool:
    if not isinstance(component, str) or not _ANDROID_COMPONENT_RE.match(component):
        return False
    pkg, cls = component.split("/", 1)
    return pkg != "." and cls != "."


def _is_valid_timeout(timeout: object) -> bool:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return False
    try:
        t = float(timeout)
    except OverflowError:
        return False
    return math.isfinite(t) and 0 < t <= _MAX_SUBPROCESS_TIMEOUT_SEC


def _normalize_shell_token(token: str) -> str:
    return token.replace("'", "").replace('"', "").replace("\\", "")


def _slice_raw_after_norm_index(raw_opt: str, norm_index: int) -> str:
    seen = 0
    for raw_idx, ch in enumerate(raw_opt):
        if ch in ("'", '"', "\\"):
            continue
        if seen == norm_index:
            return raw_opt[raw_idx + 1 :]
        seen += 1
    return ""


def _command_base(token: str) -> str:
    cmd_part = _REDIR_ATTACH_SPLIT_RE.split(token, maxsplit=1)[0]
    return os.path.basename(cmd_part) if "/" in cmd_part else cmd_part


def _short_opt_consumes_next(tok: str, value_chars: frozenset[str]) -> bool:
    if not tok.startswith("-") or tok.startswith("--") or tok == "-":
        return False
    flags = tok[1:]
    for i, ch in enumerate(flags):
        if ch in value_chars:
            return i == len(flags) - 1
    return False


def _short_opt_has_flag(tok: str, flag: str, value_chars: frozenset[str]) -> bool:
    if not tok.startswith("-") or tok.startswith("--") or tok == "-":
        return False
    for ch in tok[1:]:
        if ch == flag:
            return True
        if ch in value_chars:
            return False
    return False


def _is_command_boundary(raw_opt: str, nxt: str) -> bool:
    cmd_base = _command_base(nxt)
    return cmd_base == "input" or cmd_base in _SHELL_WRAPPERS or nxt == "!" or "$" in nxt or "$'" in raw_opt


def _extract_env_split_value(raw_opt: str, nxt: str) -> tuple[bool, str | None]:
    if nxt == "--split-string":
        return True, None
    if nxt.startswith("--split-string="):
        return True, raw_opt.split("=", 1)[1] if "=" in raw_opt else ""
    if nxt.startswith("-") and not nxt.startswith("--") and nxt != "-":
        flags = nxt[1:]
        for i, ch in enumerate(flags):
            if ch in _ENV_VALUE_SHORT_CHARS:
                return False, None
            if ch == "S":
                if i < len(flags) - 1:
                    raw_idx = raw_opt.find("S")
                    return True, raw_opt[raw_idx + 1 :] if raw_idx >= 0 else flags[i + 1 :]
                return True, None
    return False, None


def _env_split_invokes_input(raw_joined: str, depth: int) -> bool:
    if not raw_joined:
        return True
    if any(esc in raw_joined for esc in _ENV_SPLIT_UNSAFE_ESCAPES):
        return True
    try:
        split_tokens = shlex.split(raw_joined)
    except ValueError:
        return True
    if not split_tokens:
        return False
    rejoined = _EMPTY_BRACES_RE.sub("X", _AMP_REDIR_RE.sub(" ", " ".join(split_tokens)))
    if any(_segment_invokes_input(seg, depth + 1) for seg in _SHELL_SPLIT_RE.split(rejoined)):
        return True
    return _tokens_invoke_input(["env"] + rejoined.split(), depth + 1)


def _tokens_invoke_input(tokens: list[str], depth: int = 0) -> bool:
    if depth > 8:
        return True
    idx = 0
    while idx < len(tokens):
        raw_tok = tokens[idx]
        tok = _normalize_shell_token(raw_tok)
        if not tok:
            idx += 1
            continue
        if _REDIR_ONLY_RE.match(tok):
            idx += 2
            continue
        if _REDIR_FULL_RE.match(tok):
            idx += 1
            continue
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        if tok == "!":
            idx += 1
            continue
        cmd_part = _REDIR_ATTACH_SPLIT_RE.split(tok, maxsplit=1)[0]
        if "$" in cmd_part or "$'" in raw_tok:
            return True
        base = os.path.basename(cmd_part) if "/" in cmd_part else cmd_part
        if base == "input":
            return True
        if base in _COMPOUND_START_KEYWORDS:
            idx += 1
            clause: list[str] = []
            while idx < len(tokens):
                kw_tok = _normalize_shell_token(tokens[idx])
                if kw_tok in _COMPOUND_CLAUSE_KEYWORDS:
                    if _tokens_invoke_input(clause, depth + 1):
                        return True
                    clause = []
                    idx += 1
                    continue
                clause.append(tokens[idx])
                idx += 1
            return _tokens_invoke_input(clause, depth + 1)
        if base == "env":
            idx += 1
            while idx < len(tokens):
                raw_opt = tokens[idx]
                nxt = _normalize_shell_token(raw_opt)
                if _REDIR_ONLY_RE.match(nxt):
                    idx += 2
                    continue
                if _REDIR_FULL_RE.match(nxt):
                    idx += 1
                    continue
                if nxt == "--":
                    idx += 1
                    break
                is_split, inline_val = _extract_env_split_value(raw_opt, nxt)
                if is_split:
                    if inline_val is None:
                        rem = tokens[idx + 1 :]
                    else:
                        rem = [inline_val] + tokens[idx + 1 :]
                    return _env_split_invokes_input(" ".join(rem), depth)
                if nxt in _ENV_VALUE_OPTS or _short_opt_consumes_next(nxt, _ENV_VALUE_SHORT_CHARS):
                    idx += 2
                    continue
                if nxt.startswith(("--unset=", "--chdir=")):
                    idx += 1
                    continue
                if nxt.startswith("-") and nxt != "-":
                    idx += 1
                    continue
                if _ENV_ASSIGN_RE.match(nxt):
                    idx += 1
                    continue
                break
            continue
        if base == "su":
            idx += 1
            saw_user = False
            while idx < len(tokens):
                raw_opt = tokens[idx]
                nxt = _normalize_shell_token(raw_opt)
                if _REDIR_ONLY_RE.match(nxt):
                    idx += 2
                    continue
                if _REDIR_FULL_RE.match(nxt):
                    idx += 1
                    continue
                if nxt == "--":
                    idx += 1
                    break
                if nxt in ("--command", "--session-command"):
                    if idx + 1 >= len(tokens):
                        return True
                    return _tokens_invoke_input(tokens[idx + 1 :], depth + 1)
                if nxt.startswith(("--command=", "--session-command=")):
                    val = raw_opt.split("=", 1)[1] if "=" in raw_opt else ""
                    return _tokens_invoke_input([val] + tokens[idx + 1 :], depth + 1)
                if nxt == "--shell":
                    if idx + 1 < len(tokens) and _command_base(_normalize_shell_token(tokens[idx + 1])) == "input":
                        return True
                    idx += 2
                    continue
                if nxt.startswith("--shell="):
                    shell_val = _normalize_shell_token(raw_opt.split("=", 1)[1] if "=" in raw_opt else "")
                    if _command_base(shell_val) == "input":
                        return True
                    idx += 1
                    continue
                if nxt in _SU_VALUE_OPTS and nxt.startswith("--"):
                    idx += 2
                    continue
                if nxt.startswith(("--group=", "--supp-group=", "--user=")):
                    idx += 1
                    continue
                if nxt == "-":
                    idx += 1
                    continue
                if nxt.startswith("-") and not nxt.startswith("--"):
                    flags = nxt[1:]
                    consumed_next = False
                    for i, ch in enumerate(flags):
                        if ch == "c":
                            if i < len(flags) - 1:
                                val = _slice_raw_after_norm_index(raw_opt, 1 + i)
                                return _tokens_invoke_input([val] + tokens[idx + 1 :], depth + 1)
                            if idx + 1 >= len(tokens):
                                return True
                            return _tokens_invoke_input(tokens[idx + 1 :], depth + 1)
                        if ch == "s":
                            if i < len(flags) - 1:
                                if _command_base(flags[i + 1 :]) == "input":
                                    return True
                            else:
                                if (
                                    idx + 1 < len(tokens)
                                    and _command_base(_normalize_shell_token(tokens[idx + 1])) == "input"
                                ):
                                    return True
                                consumed_next = True
                            break
                        if ch in _SU_VALUE_SHORT_CHARS:
                            consumed_next = i == len(flags) - 1
                            break
                    idx += 2 if consumed_next else 1
                    continue
                if nxt.startswith("--"):
                    idx += 1
                    continue
                if not saw_user:
                    if _is_command_boundary(raw_opt, nxt):
                        break
                    saw_user = True
                    idx += 1
                    continue
                break
            continue
        if base == "timeout":
            idx += 1
            saw_duration = False
            while idx < len(tokens):
                raw_opt = tokens[idx]
                nxt = _normalize_shell_token(raw_opt)
                if _REDIR_ONLY_RE.match(nxt):
                    idx += 2
                    continue
                if _REDIR_FULL_RE.match(nxt):
                    idx += 1
                    continue
                if nxt == "--":
                    idx += 1
                    break
                if nxt in _TIMEOUT_VALUE_OPTS or _short_opt_consumes_next(nxt, _TIMEOUT_VALUE_SHORT_CHARS):
                    idx += 2
                    continue
                if nxt.startswith(("--kill-after=", "--signal=")):
                    idx += 1
                    continue
                if nxt.startswith("-") and nxt != "-":
                    idx += 1
                    continue
                if not saw_duration:
                    if _is_command_boundary(raw_opt, nxt):
                        break
                    saw_duration = True
                    idx += 1
                    continue
                break
            continue
        if base == "chrt":
            idx += 1
            saw_pid = False
            saw_priority = False
            while idx < len(tokens):
                raw_opt = tokens[idx]
                nxt = _normalize_shell_token(raw_opt)
                if _REDIR_ONLY_RE.match(nxt):
                    idx += 2
                    continue
                if _REDIR_FULL_RE.match(nxt):
                    idx += 1
                    continue
                if nxt == "--":
                    idx += 1
                    break
                if nxt == "--pid" or _short_opt_has_flag(nxt, "p", _CHRT_VALUE_SHORT_CHARS):
                    saw_pid = True
                if nxt in _CHRT_VALUE_OPTS or _short_opt_consumes_next(nxt, _CHRT_VALUE_SHORT_CHARS):
                    idx += 2
                    continue
                if nxt.startswith(("--sched-runtime=", "--sched-deadline=", "--sched-period=")):
                    idx += 1
                    continue
                if nxt.startswith("-") and nxt != "-":
                    idx += 1
                    continue
                if not saw_pid and not saw_priority:
                    if _is_command_boundary(raw_opt, nxt):
                        break
                    saw_priority = True
                    idx += 1
                    continue
                break
            continue
        if base == "taskset":
            idx += 1
            saw_pid = False
            saw_mask = False
            while idx < len(tokens):
                raw_opt = tokens[idx]
                nxt = _normalize_shell_token(raw_opt)
                if _REDIR_ONLY_RE.match(nxt):
                    idx += 2
                    continue
                if _REDIR_FULL_RE.match(nxt):
                    idx += 1
                    continue
                if nxt == "--":
                    idx += 1
                    break
                if nxt == "--pid":
                    saw_pid = True
                    idx += 1
                    continue
                if nxt == "--cpu-list":
                    idx += 1
                    continue
                if nxt.startswith("--cpu-list="):
                    saw_mask = True
                    idx += 1
                    continue
                if nxt.startswith("-") and not nxt.startswith("--") and nxt != "-":
                    flags = nxt[1:]
                    for i, ch in enumerate(flags):
                        if ch == "p":
                            saw_pid = True
                        elif ch == "c" and i < len(flags) - 1 and flags[i + 1].isdigit():
                            saw_mask = True
                            break
                    idx += 1
                    continue
                if nxt.startswith("--"):
                    idx += 1
                    continue
                if not saw_pid and not saw_mask:
                    if _is_command_boundary(raw_opt, nxt):
                        break
                    saw_mask = True
                    idx += 1
                    continue
                break
            continue
        if base == "flock":
            idx += 1
            saw_lockfile = False
            while idx < len(tokens):
                raw_opt = tokens[idx]
                nxt = _normalize_shell_token(raw_opt)
                if _REDIR_ONLY_RE.match(nxt):
                    idx += 2
                    continue
                if _REDIR_FULL_RE.match(nxt):
                    idx += 1
                    continue
                if nxt == "--":
                    idx += 1
                    break
                if nxt == "--command":
                    if idx + 1 >= len(tokens):
                        return True
                    return _tokens_invoke_input(tokens[idx + 1 :], depth + 1)
                if nxt.startswith("--command="):
                    val = raw_opt.split("=", 1)[1] if "=" in raw_opt else ""
                    return _tokens_invoke_input([val] + tokens[idx + 1 :], depth + 1)
                if nxt in _FLOCK_VALUE_OPTS and nxt.startswith("--"):
                    idx += 2
                    continue
                if nxt.startswith(("--wait=", "--timeout=", "--conflict-exit-code=")):
                    idx += 1
                    continue
                if nxt.startswith("-") and not nxt.startswith("--") and nxt != "-":
                    flags = nxt[1:]
                    consumed_next = False
                    for i, ch in enumerate(flags):
                        if ch == "c":
                            if i < len(flags) - 1:
                                val = _slice_raw_after_norm_index(raw_opt, 1 + i)
                                return _tokens_invoke_input([val] + tokens[idx + 1 :], depth + 1)
                            if idx + 1 >= len(tokens):
                                return True
                            return _tokens_invoke_input(tokens[idx + 1 :], depth + 1)
                        if ch in _FLOCK_VALUE_SHORT_CHARS:
                            consumed_next = i == len(flags) - 1
                            break
                    idx += 2 if consumed_next else 1
                    continue
                if nxt.startswith("--"):
                    idx += 1
                    continue
                if not saw_lockfile:
                    if _is_command_boundary(raw_opt, nxt):
                        break
                    saw_lockfile = True
                    idx += 1
                    continue
                break
            continue
        if base in ("nice", "stdbuf", "sudo", "exec", "xargs", "ionice"):
            if base == "nice":
                value_opts, value_chars = _NICE_VALUE_OPTS, _NICE_VALUE_SHORT_CHARS
            elif base == "ionice":
                value_opts, value_chars = _IONICE_VALUE_OPTS, _IONICE_VALUE_SHORT_CHARS
            elif base == "stdbuf":
                value_opts, value_chars = _STDBUF_VALUE_OPTS, _STDBUF_VALUE_SHORT_CHARS
            elif base == "sudo":
                value_opts, value_chars = _SUDO_VALUE_OPTS, _SUDO_VALUE_SHORT_CHARS
            elif base == "exec":
                value_opts, value_chars = _EXEC_VALUE_OPTS, _EXEC_VALUE_SHORT_CHARS
            else:
                value_opts, value_chars = _XARGS_VALUE_OPTS, _XARGS_VALUE_SHORT_CHARS
            idx += 1
            while idx < len(tokens):
                raw_opt = tokens[idx]
                nxt = _normalize_shell_token(raw_opt)
                if _REDIR_ONLY_RE.match(nxt):
                    idx += 2
                    continue
                if _REDIR_FULL_RE.match(nxt):
                    idx += 1
                    continue
                if nxt == "--":
                    idx += 1
                    break
                if base == "xargs" and nxt in _XARGS_OPTIONAL_VALUE_OPTS:
                    if idx + 1 < len(tokens):
                        val_raw = tokens[idx + 1]
                        val_tok = _normalize_shell_token(val_raw)
                        val_base = _command_base(val_tok)
                        if (
                            val_tok.startswith("-")
                            or val_tok == "!"
                            or val_base == "input"
                            or val_base in _SHELL_WRAPPERS
                            or "$" in val_tok
                            or "$'" in val_raw
                        ):
                            idx += 1
                            continue
                    idx += 2
                    continue
                if nxt in value_opts or _short_opt_consumes_next(nxt, value_chars):
                    idx += 2
                    continue
                if nxt.startswith("-") and nxt != "-":
                    idx += 1
                    continue
                if base == "sudo" and _ENV_ASSIGN_RE.match(nxt):
                    idx += 1
                    continue
                break
            continue
        if base in _SHELL_WRAPPERS:
            idx += 1
            while idx < len(tokens):
                nxt = _normalize_shell_token(tokens[idx])
                if _REDIR_ONLY_RE.match(nxt):
                    idx += 2
                    continue
                if _REDIR_FULL_RE.match(nxt):
                    idx += 1
                    continue
                if nxt == "--":
                    idx += 1
                    break
                if base in _POSIX_SHELLS and nxt in ("-o", "+o", "-O", "+O"):
                    idx += 2
                    continue
                if nxt.startswith("-") and nxt != "-":
                    idx += 1
                    continue
                if _ENV_ASSIGN_RE.match(nxt):
                    idx += 1
                    continue
                break
            continue
        return False
    return False


def _segment_invokes_input(segment: str, depth: int = 0) -> bool:
    return _tokens_invoke_input(segment.split(), depth)


def is_input_command(args):
    """True when adb shell args issue touch/key events (fail closed on bad input)."""
    if not args:
        return False
    if isinstance(args, str):
        joined = args
    elif isinstance(args, (list, tuple)):
        if not all(isinstance(arg, str) for arg in args):
            return True
        joined = " ".join(args)
    else:
        return True
    if "\x00" in joined:
        return True
    cleaned = _EMPTY_BRACES_RE.sub("X", _AMP_REDIR_RE.sub(" ", joined))
    for segment in _SHELL_SPLIT_RE.split(cleaned):
        if _segment_invokes_input(segment):
            return True
    return False


def _run(args, **kw):
    if kw.get("shell", False) is not False:
        raise ValueError("non-False shell is forbidden in _run()")
    if not isinstance(args, (list, tuple)) or not args:
        return None
    if not all(isinstance(arg, str) and "\x00" not in arg for arg in args):
        return None
    if "timeout" in kw and not _is_valid_timeout(kw["timeout"]):
        return None
    run_kw = dict(kw)
    run_kw["shell"] = False
    run_kw.setdefault("stdin", subprocess.DEVNULL)
    run_kw.setdefault("capture_output", True)
    run_kw.setdefault("text", True)
    run_kw.setdefault("encoding", "utf-8")
    run_kw.setdefault("errors", "replace")
    try:
        return subprocess.run(list(args), **run_kw)
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return None


def mac_adb_shell(serial, *args, timeout=30):
    if not _is_valid_token(serial):
        return 127, ""
    if not all(isinstance(arg, str) and "\x00" not in arg for arg in args):
        return 127, ""
    if not _is_valid_timeout(timeout):
        return 127, ""
    r = _run(["adb", "-s", serial, "shell"] + list(args), timeout=timeout)
    if r is None:
        return 127, ""
    rc = getattr(r, "returncode", None)
    if type(rc) is not int:
        return 1, ""
    raw_out = getattr(r, "stdout", None)
    stdout = raw_out if isinstance(raw_out, str) else ""
    return rc, stdout.replace("\r", "")


def inversion_enabled(serial):
    rc, out = mac_adb_shell(serial, "settings", "get", "secure", INVERSION_KEY)
    if type(rc) is not int or rc != 0 or not isinstance(out, str):
        return False
    return out.strip() == "1"


def set_inversion(serial, enabled):
    state = "1" if enabled else "0"
    rc, _out = mac_adb_shell(serial, "settings", "put", "secure", INVERSION_KEY, state)
    return type(rc) is int and rc == 0 and inversion_enabled(serial) == bool(enabled)


def apply_portrait_lock(serial):
    """Disable auto-rotate and pin natural portrait (user_rotation=0).

    Uses system settings plus best-effort ``cmd window set-user-rotation`` /
    ``wm set-user-rotation`` so OEM UIs that ignore settings still settle.
    """
    ok = True
    for key, val in (
        ("accelerometer_rotation", "0"),
        ("user_rotation", str(PORTRAIT_USER_ROTATION)),
    ):
        rc, _out = mac_adb_shell(serial, "settings", "put", "system", key, val, timeout=10)
        ok = ok and type(rc) is int and rc == 0
    # Android 11+ window window (ignore failures on older builds).
    for args in (
        ("cmd", "window", "set-user-rotation", "lock", str(PORTRAIT_USER_ROTATION)),
        ("wm", "set-user-rotation", "lock", str(PORTRAIT_USER_ROTATION)),
        ("wm", "user-rotation", "lock", str(PORTRAIT_USER_ROTATION)),
    ):
        rc, _out = mac_adb_shell(serial, *args, timeout=10)
        if type(rc) is int and rc == 0:
            break
    return ok


def lock_portrait_orientation(serial):
    """Lock portrait as the device's standing baseline (never restored)."""
    if not apply_portrait_lock(serial):
        sys.stderr.write("WARN: failed to lock portrait orientation on %s\n" % serial)


def get_default_ime(serial):
    rc, out = mac_adb_shell(serial, "settings", "get", "secure", "default_input_method")
    if type(rc) is not int or rc != 0 or not isinstance(out, str):
        return None
    ime = out.strip()
    if not ime or ime == "null" or not _is_valid_android_component(ime):
        return None
    return ime


def set_default_ime(serial, ime):
    if not _is_valid_android_component(ime):
        return False
    quoted_ime = shlex.quote(ime)
    mac_adb_shell(serial, "ime", "enable", quoted_ime)
    rc, _out = mac_adb_shell(serial, "settings", "put", "secure", "default_input_method", quoted_ime)
    return type(rc) is int and rc == 0 and get_default_ime(serial) == ime


def restore_default_ime(serial, saved_ime):
    """Switch back from automation keyboards (uiautomator2 AdbKeyboard)."""
    if saved_ime is None or saved_ime == "":
        return True
    if not _is_valid_android_component(saved_ime):
        return False
    cur = get_default_ime(serial)
    if cur == saved_ime:
        return True
    if cur != ADB_KEYBOARD and cur:
        return True
    return set_default_ime(serial, saved_ime)


def parse_foreground_component(dumpsys_text):
    """Return 'pkg/activity' from dumpsys window/activity text, or None."""
    if not dumpsys_text:
        return None
    for line in dumpsys_text.splitlines():
        if not any(
            k in line
            for k in (
                "mCurrentFocus",
                "mFocusedApp",
                "mResumedActivity",
                "topResumedActivity",
            )
        ):
            continue
        m = _FOCUS_COMPONENT_RE.search(line)
        if m:
            return "%s/%s" % (m.group(1), m.group(2))
    return None


def get_foreground_component(serial):
    """Best-effort focused activity (pkg/cls) before we steal the glass."""
    for args in (
        ("dumpsys", "window", "windows"),
        ("dumpsys", "window"),
        ("dumpsys", "activity", "activities"),
    ):
        rc, out = mac_adb_shell(serial, *args, timeout=20)
        if type(rc) is not int or rc != 0 or not isinstance(out, str) or not out:
            continue
        comp = parse_foreground_component(out)
        if comp and _is_valid_android_component(comp):
            return comp
    return None


def restore_foreground(serial, component, shell_fn=None):
    """Return to the pre-session screen at a batch endpoint.

    Launchers → HOME. Real activities → ``am start`` that component.
    Soft-fails (returns False) rather than raising — cleanup must continue.
    """
    run = shell_fn or (lambda *a, **k: mac_adb_shell(serial, *a, **k))
    if component is None or component == "":
        rc, _ = run("input", "keyevent", "KEYCODE_HOME", timeout=10)
        return type(rc) is int and rc == 0
    if not _is_valid_android_component(component):
        return False
    pkg = component.split("/", 1)[0]
    if pkg in _LAUNCHER_OR_IDLE_PKGS or pkg.endswith(".launcher"):
        rc, _ = run("input", "keyevent", "KEYCODE_HOME", timeout=10)
        return type(rc) is int and rc == 0
    quoted_component = shlex.quote(component)
    # Prefer bringing the existing task forward over a cold launch.
    rc, _ = run(
        "am",
        "start",
        "--activity-single-top",
        "--activity-brought-to-front",
        "-n",
        quoted_component,
        timeout=15,
    )
    if type(rc) is int and rc == 0:
        return True
    rc, _ = run("am", "start", "-n", quoted_component, timeout=15)
    return type(rc) is int and rc == 0


def ssh_presence(host, action, label, agent):
    if host is None or host == "":
        return 127, "no ssh host"
    if not _is_valid_token(host):
        return 127, "invalid ssh host"
    host = dev.resolve_ssh_host(host) or host
    if not _is_valid_token(host):
        return 127, "invalid ssh host"
    if not isinstance(action, str) or not _PRESENCE_ACTION_RE.match(action):
        return 127, "invalid presence action"
    if label is None:
        label = ""
    elif not isinstance(label, str) or _has_unsafe_text_chars(label):
        return 127, "invalid presence label"
    if agent is None:
        agent = ""
    elif not isinstance(agent, str) or _has_unsafe_text_chars(agent):
        return 127, "invalid presence agent"
    quiet = os.environ.get("STAYTURGID_PRESENCE_QUIET") == "1"
    quiet_export = "export STAYTURGID_PRESENCE_QUIET=1; " if quiet else ""
    # Prefer single-root deploy path; fall back to legacy ~/ shim if present.
    remote = '%sif [ -x %s ]; then P=%s; elif [ -x %s ]; then P=%s; else exit 127; fi; "$P" %s %s %s' % (
        quiet_export,
        PRESENCE_SCRIPT,
        PRESENCE_SCRIPT,
        PRESENCE_SCRIPT_LEGACY,
        PRESENCE_SCRIPT_LEGACY,
        _shell_quote(action),
        _shell_quote(label),
        _shell_quote(agent),
    )
    # request-screen uses termux-dialog; on Fire OS that can hang past the
    # on-device timeout — keep Mac SSH timeout tight and report distinctly.
    # on/off: Fire torch/notification used to blow 30s; presence.py now skips
    # torch when STAYTURGID_NO_LOCAL_ADB=1, but keep a little headroom.
    if action == "request-screen":
        limit = 25
    elif action in ("on", "off"):
        limit = 45
    else:
        limit = 30
    try:
        r = subprocess.run(
            ["ssh"] + dev.SSH_OPTS + [host, remote],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=limit,
        )
    except subprocess.TimeoutExpired:
        return 124, "ssh presence timed out after %ss (action=%s)" % (limit, action)
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as e:
        return 127, _strip_unsafe_text_chars(str(e))
    rc = getattr(r, "returncode", None)
    if type(rc) is not int:
        rc = 127
    raw_out = getattr(r, "stdout", None)
    raw_err = getattr(r, "stderr", None)
    stdout = raw_out if isinstance(raw_out, str) else ""
    stderr = raw_err if isinstance(raw_err, str) else ""
    return rc, _strip_unsafe_text_chars(stdout + stderr)


def _shell_quote(text):
    if not isinstance(text, str):
        raise TypeError("shell argument must be a str")
    if "\x00" in text:
        raise ValueError("embedded null byte in shell argument")
    return "'" + text.replace("'", "'\"'\"'") + "'"


def guarded_adb_shell(serial, active, *args, timeout=30):
    """adb shell wrapper that blocks input unless inversion is on."""
    if active and is_input_command(args) and not inversion_enabled(serial):
        raise ScreenControlError(
            "refusing adb input on %s: accessibility display inversion is off "
            "(screen-control session required)" % serial
        )
    return mac_adb_shell(serial, *args, timeout=timeout)


class ScreenControlSession:
    """Context manager: consent + inverted screen for UI automation."""

    def __init__(
        self,
        host,
        label=None,
        agent=None,
        skip_request=False,
        restore_screen=True,
    ):
        self.host = host
        self.serial = dev.resolve_adb(host)
        self.label = label or host
        self.agent = agent or os.environ.get("STAYTURGID_AGENT", "Auto")
        self.skip_request = skip_request
        # At batch endpoint (__exit__), try to put the prior app back on screen.
        self.restore_screen = bool(restore_screen)
        self.active = False
        self._skip = os.environ.get("STAYTURGID_SKIP_PRESENCE") == "1"
        self._saved_ime = None
        self._saved_component = None
        self._stop_keepalive = threading.Event()
        self._keepalive_thread = None
        self._lease_session_id = None
        self._lease_acquired = False
        self.purpose = os.environ.get("STAYTURGID_SCREEN_PURPOSE", "ui-automation")

    def _device_ids_for_lease(self):
        ids = [self.host, self.serial]
        try:
            row = dev.device_row(self.host)
            if row:
                usb, ts_ip, lan = row
                if usb and usb != "-":
                    ids.append(usb)
                if ts_ip and ts_ip != "-":
                    ids.append("%s:5555" % ts_ip)
                if lan and lan != "-":
                    ids.append("%s:5555" % lan)
        except Exception:
            pass
        return ids

    def _acquire_cross_project_lease(self):
        """Mac-side DSCL lease so other projects see we hold the glass."""
        try:
            lease = dsl.acquire(
                self.host,
                device_ids=self._device_ids_for_lease(),
                purpose=self.purpose,
                agent=self.agent,
                project=dsl.project_id(),
            )
            self._lease_session_id = lease.get("holder", {}).get("session_id")
            self._lease_acquired = True
            print("screen-lease acquired %s (%s)" % (self.host, dsl.format_holder(lease)))
        except dsl.LeaseConflict as e:
            raise ScreenControlError(
                "screen control blocked on %s — %s. "
                "Wait for the other project to FREE the device, or set "
                "DEVICE_SCREEN_CONTROL_FORCE=1 / STAYTURGID_SCREEN_LEASE_FORCE=1 "
                "only if you intentionally steal the glass." % (self.host, e)
            ) from e

    def _release_cross_project_lease(self):
        if not self._lease_acquired:
            return
        try:
            dsl.release(self.host, session_id=self._lease_session_id)
        except Exception as e:
            sys.stderr.write("WARN: screen-lease release on %s: %s\n" % (self.host, e))
        self._lease_acquired = False

    def _keepalive_loop(self):
        """Keep inversion on + presence lease fresh across idle gaps in a batch."""
        while not self._stop_keepalive.wait(HOLD_KEEPALIVE_SEC):
            if not self.active:
                return
            try:
                if not inversion_enabled(self.serial):
                    if set_inversion(self.serial, True):
                        sys.stderr.write("WARN: re-enabled display inversion on %s (hold keepalive)\n" % self.host)
                if not self._skip:
                    # Extend lease without torch/dialog (quiet if already quiet).
                    ssh_presence(self.host, "guard", self.label, self.agent)
                if self._lease_acquired:
                    dsl.heartbeat(self.host, session_id=self._lease_session_id)
                apply_portrait_lock(self.serial)
            except Exception as e:
                sys.stderr.write("WARN: screen-control keepalive on %s: %s\n" % (self.host, e))

    def _start_keepalive(self):
        self._stop_keepalive.clear()
        t = threading.Thread(
            target=self._keepalive_loop,
            name="screen-control-keepalive-%s" % self.host,
            daemon=True,
        )
        self._keepalive_thread = t
        t.start()

    def _stop_keepalive_thread(self):
        self._stop_keepalive.set()
        t = self._keepalive_thread
        self._keepalive_thread = None
        if t is not None and t.is_alive():
            t.join(timeout=2.0)

    def __enter__(self):
        # Cross-project lease first — fail before consent/inversion if busy.
        self._acquire_cross_project_lease()
        try:
            return self._enter_session()
        except Exception:
            self._release_cross_project_lease()
            raise

    def _enter_session(self):
        safe_host = _strip_unsafe_text_chars(str(self.host))
        if not _is_valid_token(self.serial):
            raise ScreenControlError("invalid adb serial for %s" % safe_host)
        _run(["adb", "connect", self.serial], timeout=15)
        _run(["adb", "-s", self.serial, "wait-for-device"], timeout=30)
        # Capture before clearance/consent so we restore what the human saw.
        # DISABLED 2026-07-14 (H9): foreground save/restore is unreliable across
        # different launchers and Android versions. Commented out for now; may add
        # back via FIRERPA OCR/screen-control when the approach is more robust.
        # self._saved_component = get_foreground_component(self.serial)
        lock_portrait_orientation(self.serial)
        cleared = uc.clear_ui_obstructions(self.serial, mac_adb_shell)
        if cleared:
            print("Cleared UI obstructions on %s: %s" % (self.host, ", ".join(cleared)))
        self._saved_ime = get_default_ime(self.serial)

        if self._skip:
            sys.stderr.write(
                "WARN: STAYTURGID_SKIP_PRESENCE=1 — skipping consent/torch; display inversion still required\n"
            )
        elif not self.skip_request:
            rc, out = ssh_presence(self.host, "request-screen", self.label, self.agent)
            if type(rc) is int and rc == 75:
                raise ScreenControlError("screen control denied on %s" % safe_host)
            # rc 127 = presence script missing — fail closed (do not skip consent).
            if type(rc) is not int or rc != 0:
                raise ScreenControlError(
                    "request-screen failed on %s (rc=%s): %s" % (safe_host, rc, _strip_unsafe_text_chars(str(out)))
                )

        # Inversion is the visible "agent has the glass" signal — always on,
        # including SKIP_PRESENCE. Input stays gated on inversion.
        if not set_inversion(self.serial, True):
            raise ScreenControlError(
                "failed to enable display inversion on %s" % _strip_unsafe_text_chars(str(self.serial))
            )

        if not self._skip:
            rc, out = ssh_presence(self.host, "on", self.label, self.agent)
            # Presence missing (127) or other failure: fail closed — do not leave
            # inversion on without torch/notification/lease.
            if type(rc) is not int or rc != 0:
                set_inversion(self.serial, False)
                raise ScreenControlError(
                    "agent-presence on failed on %s (rc=%s): %s" % (safe_host, rc, _strip_unsafe_text_chars(str(out)))
                )

        self.active = True
        self._start_keepalive()
        return self

    def __exit__(self, exc_type, exc, tb):
        if not self.active:
            return False

        self._stop_keepalive_thread()

        # DISABLED 2026-07-14 (H9): foreground save/restore is unreliable.
        # Kept for reference; see comment in _enter_session().
        # if self.restore_screen:
        #     try:
        #         ok = restore_foreground(
        #             self.serial,
        #             self._saved_component,
        #             shell_fn=self.shell,
        #         )
        #         if ok and self._saved_component:
        #             print("Restored prior screen on %s: %s" % (self.host, self._saved_component))
        #         elif not ok:
        #             sys.stderr.write(
        #                 "WARN: failed to restore prior screen on %s (%s)\n"
        #                 % (self.host, self._saved_component or "HOME")
        #             )
        #     except Exception as e:
        #         sys.stderr.write("WARN: restore prior screen on %s: %s\n" % (self.host, e))

        if not self._skip:
            ssh_presence(self.host, "off", self.label, self.agent)
        if not set_inversion(self.serial, False):
            sys.stderr.write("WARN: failed to disable display inversion on %s\n" % self.serial)
        if not restore_default_ime(self.serial, self._saved_ime):
            sys.stderr.write("WARN: failed to restore keyboard IME on %s\n" % self.serial)
        self._release_cross_project_lease()
        self.active = False
        return False

    def shell(self, *args, **kwargs):
        return guarded_adb_shell(self.serial, self.active, *args, **kwargs)

    def tap(self, x, y):
        self.shell("input", "tap", str(x), str(y))

    def sleep(self, seconds):
        time.sleep(seconds)
