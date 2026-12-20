#!/usr/bin/env python3
"""Run stayturgid verification + drift detection via Ansible.

Usage:
  python3 control/bin/verify_drift.py [--host oneui-device] [--all]
  just verify-drift oneui-device
"""

from __future__ import annotations

import argparse
import subprocess
import sys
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
    except BoundaryUnavailable as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    try:
        proc = subprocess.run(
            command,
            env=env,
            timeout=VERIFY_DRIFT_TIMEOUT_SEC,
            check=False,
        )
    except subprocess.TimeoutExpired:
        print(
            f"ERROR: {PLAYBOOK.name} did not finish within {VERIFY_DRIFT_TIMEOUT_SEC}s",
            file=sys.stderr,
        )
        return 124
    except OSError as exc:
        print(f"ERROR: failed to run {command[0]}: {exc}", file=sys.stderr)
        return 1
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
