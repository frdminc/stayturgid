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
release/tag, and records the pending set in STATE_PATH on every run.

Telegram (hermes) fires only when that set CHANGES since the previous run
(new package, new latest tag, or pending updates cleared) — Jobber runs
this repeatedly and an unchanged set must not re-nag the operator; it is
still printed to stdout for the Jobber log. This checker never installs
anything; bumping pins is an operator/ansible change.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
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
HTTP_TIMEOUT_SEC = 30
HERMES_TIMEOUT_SEC = 30
_GH_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")

# This project's own release is tracked separately (native-agent release
# process), not by this upstream-third-party checker.
SKIP_IDS = {"org.stayturgid.agent"}

NO_UPDATES_MESSAGE = "No pinned APK updates available."
CLEARED_MESSAGE = "Stayturgid pinned APK updates cleared: all pinned APKs match their latest GitHub tags."


def _is_valid_gh_repo(gh_repo):
    if not isinstance(gh_repo, str) or not _GH_REPO_RE.fullmatch(gh_repo):
        return False
    owner, repo = gh_repo.split("/", 1)
    return owner not in {".", ".."} and repo not in {".", ".."}


def latest_tag_for(gh_repo):
    if not _is_valid_gh_repo(gh_repo):
        print(f"Error checking {gh_repo!r}: invalid GitHub repository slug", file=sys.stderr)
        return None

    url = f"https://api.github.com/repos/{gh_repo}/releases/latest"
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "stayturgid-updater")

    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SEC) as response:  # nosec B310  # fixed-scheme https URL, ansible-pinned repos
            raw_release = response.read()
    except urllib.error.HTTPError as e:
        if e.code != 404:
            print(f"Error checking {gh_repo}: {e}")
            return None
        # Some repos might not use releases, check tags instead.
        url = f"https://api.github.com/repos/{gh_repo}/tags"
        req = urllib.request.Request(url)
        req.add_header("User-Agent", "stayturgid-updater")
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SEC) as response:  # nosec B310  # same fixed-scheme GitHub API URL
                raw_tags = response.read()
            tags_data = json.loads(raw_tags.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError) as ex:
            print(f"Error parsing tags JSON for {gh_repo}: {ex}")
            return None
        except Exception as ex:
            print(f"Error checking tags for {gh_repo}: {ex}")
            return None
        if not isinstance(tags_data, list) or not tags_data or not isinstance(tags_data[0], dict):
            return None
        name = tags_data[0].get("name")
        return name if isinstance(name, str) and name.strip() else None
    except Exception as e:
        print(f"Error checking {gh_repo}: {e}")
        return None

    try:
        release_data = json.loads(raw_release.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError) as e:
        print(f"Error parsing release JSON for {gh_repo}: {e}")
        return None
    if not isinstance(release_data, dict):
        return None
    tag = release_data.get("tag_name")
    return tag if isinstance(tag, str) and tag.strip() else None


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
    except (OSError, ValueError, RecursionError):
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
    parent = os.path.dirname(os.path.abspath(path))
    fd = None
    tmp = None
    replaced = False
    try:
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=parent)
        f = os.fdopen(fd, "w", encoding="utf-8")
        fd = None  # Ownership transferred to the file object.
        with f:
            json.dump(payload, f, indent=2)
            f.write("\n")
        os.replace(tmp, path)
        replaced = True
    except OSError as exc:
        print(f"WARN: could not write state {path}: {exc}", file=sys.stderr)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp is not None and not replaced:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def hermes_notify(message):
    try:
        target = resolve_target(HERMES_ROUTE)
        subprocess.run(
            ["hermes", "send", "-t", target, message],
            check=False,
            timeout=HERMES_TIMEOUT_SEC,
        )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"WARN: could not send hermes notification: {exc}", file=sys.stderr)


def main():
    try:
        yaml_path = os.path.join(
            _REPO_ROOT, "ansible_collections/stayturgid/android_common/roles/bootstrap_apks/defaults/main.yml"
        )

        try:
            with open(yaml_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except (OSError, yaml.YAMLError) as exc:
            print(f"Error reading {yaml_path}: {exc}", file=sys.stderr)
            return 1

        if not isinstance(data, dict):
            print(f"Error reading {yaml_path}: expected top-level mapping", file=sys.stderr)
            return 1

        apks = data.get("stayturgid_bootstrap_apks", [])
        if not isinstance(apks, list):
            print(f"Error reading {yaml_path}: stayturgid_bootstrap_apks must be a list", file=sys.stderr)
            return 1

        updates = []

        for apk in apks:
            if not isinstance(apk, dict):
                continue
            apk_id = apk.get("id")
            if isinstance(apk_id, str) and apk_id in SKIP_IDS:
                continue

            gh_repo = apk.get("gh_repo")
            gh_tag = apk.get("gh_tag")
            # A gh_latest entry follows the newest release by itself (the agent, Termux, Shizuku), so it
            # can never be behind; only a pinned entry (Tailscale) has a lock to nag about.
            if (
                apk.get("gh_latest")
                or not isinstance(gh_repo, str)
                or not gh_repo
                or not isinstance(gh_tag, str)
                or not gh_tag
            ):
                continue

            latest_tag = latest_tag_for(gh_repo)
            if latest_tag and latest_tag != gh_tag:
                updates.append(f"{gh_repo}: {gh_tag} -> {latest_tag}")

        updates = normalize_updates(updates)
        last_updates = load_last_updates(STATE_PATH)
        write_state(STATE_PATH, updates)

        if updates != last_updates:
            if updates:
                message = format_updates_message(updates)
            else:
                # Pending set went non-empty -> empty (pins bumped / tags rolled
                # back): tell the operator the nag is resolved.
                message = CLEARED_MESSAGE
            print(message)
            hermes_notify(message)
        else:
            # Same pending set as the previous run: Jobber log only, no re-nag.
            print(format_updates_message(updates) if updates else NO_UPDATES_MESSAGE)

        return 0
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
