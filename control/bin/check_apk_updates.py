#!/usr/bin/env uv run
# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "pyyaml>=6.0.1",
# ]
# ///

"""Notify when pinned bootstrap APKs fall behind their latest GitHub releases.

Reads ``stayturgid_bootstrap_apks`` pins from the bootstrap_apks role
defaults (``gh_latest`` entries follow the newest release and are skipped),
compares each pinned ``gh_tag`` against the repo's latest
release/tag, and persists the notified pending set in STATE_PATH once
delivery succeeds (or when the set is unchanged).

Telegram (hermes) fires only when that set CHANGES since the previous run
(new package, new latest tag, or pending updates cleared) — Jobber runs
this repeatedly and an unchanged set must not re-nag the operator; it is
still printed to stdout for the Jobber log. This checker never installs
anything; bumping pins is an operator/ansible change.
"""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

import yaml

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from control.lib.hermes_notify import resolve_target  # noqa: E402

HERMES_ROUTE = "stayturgid.apk-updates"
STATE_PATH = os.path.expanduser("~/.local/state/stayturgid/apk-updates.json")

# This project's own release is tracked separately (native-agent release
# process), not by this upstream-third-party checker.
SKIP_IDS = {"org.stayturgid.agent"}

NO_UPDATES_MESSAGE = "No pinned APK updates available."
CLEARED_MESSAGE = "Stayturgid pinned APK updates cleared: all pinned APKs match their latest GitHub tags."


HTTP_TIMEOUT_SECONDS = 30


def lookup_latest_tag(gh_repo):
    """Return (tag_name, ok); ok is False when the HTTP/network/JSON lookup fails."""
    url = f"https://api.github.com/repos/{gh_repo}/releases/latest"
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "stayturgid-updater")

    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as response:  # nosec B310  # fixed-scheme https URL, ansible-pinned repos
            release_data = json.loads(response.read().decode())
            return release_data.get("tag_name"), True
    except urllib.error.HTTPError as e:
        if e.code != 404:
            print(f"Error checking {gh_repo}: {e}")
            return None, False
        # Some repos might not use releases, check tags instead.
        url = f"https://api.github.com/repos/{gh_repo}/tags"
        req = urllib.request.Request(url)
        req.add_header("User-Agent", "stayturgid-updater")
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as response:  # nosec B310  # same fixed-scheme GitHub API URL
                tags_data = json.loads(response.read().decode())
                return (tags_data[0].get("name") if tags_data else None), True
        except Exception as ex:
            print(f"Error checking tags for {gh_repo}: {ex}")
            return None, False
    except Exception as e:
        print(f"Error checking {gh_repo}: {e}")
        return None, False


def latest_tag_for(gh_repo):
    tag, _ok = lookup_latest_tag(gh_repo)
    return tag


def normalize_updates(updates):
    """Sorted unique update lines — the comparison/persistence form."""
    return sorted(set(updates))


def format_updates_message(updates):
    return "Stayturgid pinned APK updates available:\n" + "\n".join(updates)


def load_last_updates(path):
    """Pending-update lines recorded by the previous run; [] if none.

    A missing or corrupt state file reads as empty, which fails toward one
    extra notification rather than silencing a real change.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    updates = data.get("updates") if isinstance(data, dict) else None
    if not isinstance(updates, list):
        return []
    return normalize_updates([u for u in updates if isinstance(u, str)])


def write_state(path, updates):
    """Write state atomically; failures are non-fatal so notify can still run."""
    payload = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "updates": updates,
    }
    tmp = f"{path}.tmp"
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")
        os.replace(tmp, path)
    except OSError as exc:
        print(f"WARN: could not write state {path}: {exc}", file=sys.stderr)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def hermes_notify(message: str) -> bool:
    target = resolve_target(HERMES_ROUTE)
    try:
        result = subprocess.run(["hermes", "send", "-t", target, message], check=False, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"WARN: hermes notify failed: {exc}", file=sys.stderr)
        return False
    if result.returncode != 0:
        print(f"WARN: hermes notify exited with status {result.returncode}", file=sys.stderr)
        return False
    return True


def main():
    yaml_path = os.path.join(
        _REPO_ROOT, "ansible_collections/stayturgid/android_common/roles/bootstrap_apks/defaults/main.yml"
    )

    with open(yaml_path, "r") as f:
        data = yaml.safe_load(f)

    apks = data.get("stayturgid_bootstrap_apks", [])
    updates = []
    lookup_failed = False

    for apk in apks:
        if apk.get("id") in SKIP_IDS:
            continue

        gh_repo = apk.get("gh_repo")
        gh_tag = apk.get("gh_tag")
        # A gh_latest entry follows the newest release by itself (the agent, Termux, Shizuku), so it
        # can never be behind; only a pinned entry (Tailscale) has a lock to nag about.
        if apk.get("gh_latest") or not gh_repo or not gh_tag:
            continue

        latest_tag, ok = lookup_latest_tag(gh_repo)
        if not ok:
            lookup_failed = True
            continue
        if latest_tag and latest_tag != gh_tag:
            updates.append(f"{gh_repo}: {gh_tag} -> {latest_tag}")

    if lookup_failed:
        print(
            "WARN: skipping state update/clear notification because at least one GitHub lookup failed.",
            file=sys.stderr,
        )
        return 0

    updates = normalize_updates(updates)
    last_updates = load_last_updates(STATE_PATH)

    if updates != last_updates:
        if updates:
            message = format_updates_message(updates)
        else:
            # Pending set went non-empty -> empty (pins bumped / tags rolled
            # back): tell the operator the nag is resolved.
            message = CLEARED_MESSAGE
        print(message)
        if hermes_notify(message):
            write_state(STATE_PATH, updates)
        else:
            print("WARN: preserving previous notification state so the next run will retry.", file=sys.stderr)
    else:
        write_state(STATE_PATH, updates)
        # Same pending set as the previous run: Jobber log only, no re-nag.
        print(format_updates_message(updates) if updates else NO_UPDATES_MESSAGE)

    return 0


if __name__ == "__main__":
    sys.exit(main())
