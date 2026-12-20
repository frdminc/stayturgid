#!/usr/bin/env python3
"""Run stayturgid verification + drift detection via Ansible.

Usage:
  python3 control/bin/verify_drift.py [--host oneui-device] [--all]
  just verify-drift oneui-device
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PLAYBOOK = REPO_ROOT / "ansible" / "playbooks" / "fleet" / "verify-drift.yml"
VERIFY_DRIFT_TIMEOUT_SEC = 120

sys.path.insert(0, str(REPO_ROOT / "control" / "lib"))
from ansible_context import (
    AnsibleConfigError,
    require_limit_hosts,
    resolve_ansible_context,
    resolved_env,
)
from secretspec_exec import BoundaryUnavailable, secretspec_run


def _stop_session(proc: subprocess.Popen[bytes]) -> bool:
    """Stop the playbook process group and return whether it was observed gone."""
    try:
        for sig, grace in ((signal.SIGTERM, 5), (signal.SIGKILL, 2)):
            try:
                os.killpg(proc.pid, sig)
            except PermissionError:
                # Recheck as children exit, including after a denied signal.
                pass
            deadline = time.monotonic() + grace
            while True:
                # Darwin can return EPERM for a group containing only zombies.
                leader_reaped = proc.poll() is not None
                remaining = deadline - time.monotonic()
                try:
                    os.killpg(proc.pid, 0)
                except PermissionError:
                    # Allow the leader to be reaped and still escalate after TERM.
                    if sig == signal.SIGKILL and remaining <= 0 and leader_reaped:
                        raise
                if remaining <= 0:
                    break
                time.sleep(min(0.1, remaining))
    except ProcessLookupError:
        proc.poll()
        return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify stayturgid device state")
    parser.add_argument("--host", help="Single host alias (oneui-device, stock-android-device, fireos-device)")
    parser.add_argument("--all", action="store_true", help="Verify all fleet devices")
    args = parser.parse_args(argv)

    if args.host:
        hosts = args.host
    elif args.all:
        hosts = "stayturgid"
    else:
        print("Specify --host <alias> or --all")
        return 1

    try:
        context = resolve_ansible_context(REPO_ROOT)
        require_limit_hosts(context, hosts)
        env = dict(resolved_env(REPO_ROOT))
    except AnsibleConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    env["ANSIBLE_STDOUT_CALLBACK"] = "default"

    try:
        command = secretspec_run(
            "ansible-playbook",
            str(PLAYBOOK),
            "-l",
            hosts,
        )
    except (BoundaryUnavailable, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    try:
        # Start a dedicated session so timeouts stop sudo-secretspec and any
        # ansible-playbook descendants together instead of orphaning children.
        proc = subprocess.Popen(command, env=env, start_new_session=True)
    except OSError as exc:
        executable = command[0] if command else "ansible-playbook"
        print(f"ERROR: failed to run {executable}: {exc}", file=sys.stderr)
        return 1

    try:
        return proc.wait(timeout=VERIFY_DRIFT_TIMEOUT_SEC)
    except subprocess.TimeoutExpired:
        try:
            if _stop_session(proc):
                cleanup = "The playbook process group exited."
            else:
                cleanup = f"Could not confirm exit of playbook process group {proc.pid} after attempting termination."
        except PermissionError:
            cleanup = (
                f"Permission denied while stopping or checking playbook process group {proc.pid}. "
                "Cleanup could not be confirmed."
            )
        print(
            f"ERROR: {PLAYBOOK.name} did not finish within {VERIFY_DRIFT_TIMEOUT_SEC}s. {cleanup}",
            file=sys.stderr,
        )
        return 124


if __name__ == "__main__":
    sys.exit(main())
