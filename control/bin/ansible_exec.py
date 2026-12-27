#!/usr/bin/env python3
"""Run an Ansible playbook with the active site-overlay configuration.

This is the small bridge used by direct ``just`` recipes.  It gives those
recipes the same ANSIBLE_CONFIG precedence as ``deploy_fleet.py`` while still
pinning product assets to this checkout.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control.lib.ansible_context import (
    AnsibleConfigError,
    require_fresh_checkout,
    require_inventory,
    resolve_ansible_context,
    resolved_env,
)
from control.lib.secretspec_exec import secretspec_run

DEFAULT_ANSIBLE_TIMEOUT_SECONDS = 3600
TERM_GRACE_SECONDS = 5.0
KILL_GRACE_SECONDS = 2.0


def _ansible_timeout() -> int:
    raw = os.environ.get("STAYTURGID_ANSIBLE_TIMEOUT", str(DEFAULT_ANSIBLE_TIMEOUT_SECONDS))
    try:
        value = int(raw)
        return value if value > 0 else DEFAULT_ANSIBLE_TIMEOUT_SECONDS
    except ValueError:
        return DEFAULT_ANSIBLE_TIMEOUT_SECONDS


def _reap_process(proc: subprocess.Popen[bytes]) -> None:
    """Reap ``proc`` if it has not already exited."""
    if proc.poll() is None:
        try:
            proc.wait(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> bool:
    """Stop ``proc``'s process group (SIGTERM -> grace -> SIGKILL) and reap ``proc``.

    Returns True once the process group is observed gone (ESRCH), False if exit
    could not be confirmed within the grace windows.
    """
    pgid = proc.pid
    interrupted = False
    try:
        for sig, grace in ((signal.SIGTERM, TERM_GRACE_SECONDS), (signal.SIGKILL, KILL_GRACE_SECONDS)):
            try:
                try:
                    os.killpg(pgid, sig)
                except PermissionError:
                    if proc.poll() is None:
                        try:
                            if sig == signal.SIGTERM:
                                proc.terminate()
                            else:
                                proc.kill()
                        except OSError:
                            pass
                deadline = time.monotonic() + grace
                while True:
                    proc.poll()
                    remaining = deadline - time.monotonic()
                    try:
                        os.killpg(pgid, 0)
                    except PermissionError:
                        pass
                    if remaining <= 0:
                        break
                    time.sleep(min(0.05, remaining))
            except KeyboardInterrupt:
                interrupted = True
                if sig == signal.SIGTERM:
                    continue
                break
    except ProcessLookupError:
        _reap_process(proc)
        if interrupted:
            raise KeyboardInterrupt from None
        return True

    _reap_process(proc)
    if interrupted:
        raise KeyboardInterrupt from None
    return False


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] != "ansible-playbook":
        print("Usage: ansible_exec.py ansible-playbook <playbook> [arguments...]", file=sys.stderr)
        return 2

    try:
        # Silent resolve for the inventory preflight; resolved_env() re-resolves
        # (announcing once) and — crucially — also pins ANSIBLE_ROLES_PATH and
        # ANSIBLE_COLLECTIONS_PATH to this checkout. Without those, a site
        # overlay whose ansible.cfg omits product paths (the norm) can't find
        # the product roles/collections, so e.g. `just deploy-mac` failed with
        # "role 'control_node' was not found". Matches deploy_fleet.py.
        context = resolve_ansible_context(REPO_ROOT, announce=False)
        require_inventory(context)
        require_fresh_checkout(REPO_ROOT)
        env = resolved_env(REPO_ROOT)
    except AnsibleConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    command = secretspec_run(
        "ansible-playbook",
        "-e",
        f"stayturgid_repo_root={REPO_ROOT}",
        *args[1:],
    )
    timeout = _ansible_timeout()
    try:
        proc = subprocess.Popen(command, cwd=REPO_ROOT, env=env, start_new_session=True)
    except FileNotFoundError:
        print("ERROR: secretspec or ansible-playbook not found", file=sys.stderr)
        return 127

    try:
        proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        terminated = _terminate_process_group(proc)
        if terminated:
            print(f"ERROR: ansible-playbook timed out after {timeout}s", file=sys.stderr)
        else:
            print(
                f"ERROR: ansible-playbook timed out after {timeout}s "
                f"(could not confirm exit of process group {proc.pid})",
                file=sys.stderr,
            )
        return 124
    except KeyboardInterrupt:
        _terminate_process_group(proc)
        raise

    return 0 if proc.returncode is None else proc.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
