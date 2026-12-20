# -*- coding: utf-8 -*-
"""Detect (and restart) a Termux sshd listener that outlived its own binary.

An `openssh` package upgrade replaces `sshd`, `sshd-session` and `sshd-auth` under
a running listener. The old listener keeps running from the deleted inode, hands
host keys to the NEW `sshd-session` and every login dies before the banner:
`parse_hostkeys: parse pubkey: unexpected internal error` on the phone,
`kex_exchange_identification: Connection reset by peer` on the control node
(p7a, 2026-11-21, openssh 10.5p1 -> 10.6p2, 242 failed connections). Nothing
noticed because sshd was "running". The cure is a listener restart (established
sessions survive it).

The check is one shell script so the same logic runs over adb + run-as
(`termux_run_as.ensure_sshd`, before any SSH exists) and on the phone itself
(`stayturgid.termux.termux_sshd`, `restart_stale`). It is read-only.

Output, two lines::

    fresh | stale deleted-exe | stale binary-replaced | unknown <why>
    supervised=yes | supervised=no

`stale` means the listener must be restarted. `unknown` never triggers a restart:
a missing pidfile or an unreadable /proc entry is not evidence of a stale
listener. Staleness compares the listener's `/proc/PID/exe` link for ` (deleted)`
and its `dev:inode` against `$PREFIX/bin/sshd` instead of ctime/mtime, so a
`chmod` or `touch` never kills a healthy unsupervised listener.

Residual gap: a running listener holds no open fd or mapping to
`$PREFIX/libexec/sshd-session` (it forks/execs it per connection), so this
read-only inode check cannot observe a split/partial rebuild that replaces only
`sshd-session` while keeping `bin/sshd`'s inode. Checking `ctime`/`mtime` would
false-positive on `chmod`/`touch`, and checking running `sshd-session` children's
`/proc/*/exe` would false-positive on pre-upgrade sessions that survived a
listener restart. Termux ships `sshd` and `sshd-session` in the same `openssh`
package, so normal upgrades always replace `bin/sshd`'s inode.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import re
import shlex

TERMUX_PREFIX = "/data/data/com.termux/files/usr"

_CHECK_BODY = r"""
verdict() {
  echo "$*"
  sup=no
  st="$(SVDIR="$PREFIX/var/service" "$PREFIX/bin/sv" status sshd 2>/dev/null)" && sup=yes
  # runsv existing is not enough: the pidfile's listener must be runsv's own child, or a bare
  # listener (stale) sits beside a runsv whose sshd cannot bind, and sv could not act on it.
  if [ "$sup" = yes ] && [ -n "${pid:-}" ]; then
    svpid=""
    case "$st" in *"(pid "*) svpid="${st#*(pid }"; svpid="${svpid%%)*}";; esac
    [ "$svpid" = "$pid" ] || sup=no
  fi
  echo "supervised=$sup"
  exit 0
}
pid="$(cat "$PREFIX/var/run/sshd.pid" 2>/dev/null)"
case "$pid" in ''|*[!0-9]*) verdict unknown no-pidfile;; esac
[ -d "$PROC/$pid" ] || verdict unknown pid-gone
argv0="$(tr '\0' '\n' < "$PROC/$pid/cmdline" 2>/dev/null | head -n 1)"
case "${argv0##*/}" in sshd) ;; *) verdict unknown pid-not-sshd;; esac
exe="$(readlink "$PROC/$pid/exe" 2>/dev/null)"
case "$exe" in *" (deleted)") verdict stale deleted-exe;; '') verdict unknown exe-unreadable;; esac
exe_id="$("$STATCMD" -L -c '%d:%i' "$PROC/$pid/exe" 2>/dev/null)"
case "$exe_id" in ''|*[!0-9:]*|*:*:*) verdict unknown exe-stat-unreadable;; ?*:?*) ;; *) verdict unknown exe-stat-unreadable;; esac
bin_id="$("$STATCMD" -L -c '%d:%i' "$PREFIX/bin/sshd" 2>/dev/null)"
case "$bin_id" in ''|*[!0-9:]*|*:*:*) verdict unknown no-binary-id;; ?*:?*) ;; *) verdict unknown no-binary-id;; esac
if [ "$exe_id" != "$bin_id" ]; then verdict stale binary-replaced; fi
# Note: libexec/sshd-session is not mapped into the listener process, so inode
# comparison cannot detect an sshd-session-only replacement (see module docstring).
verdict fresh
"""

_RESTART_BODY = r"""
SVDIR="$PREFIX/var/service" "$PREFIX/bin/sv" status sshd >/dev/null 2>&1 || { echo "sshd is not supervised by runit; not restarting" >&2; exit 3; }
SVDIR="$PREFIX/var/service" "$PREFIX/bin/sv" restart sshd
"""


_RETIRE_BODY = r"""
pid="$(cat "$PREFIX/var/run/sshd.pid" 2>/dev/null)"
case "$pid" in ''|*[!0-9]*) echo "no sshd pidfile; not killing anything" >&2; exit 3;; esac
argv0="$(tr '\0' '\n' < "$PROC/$pid/cmdline" 2>/dev/null | head -n 1)"
case "${argv0##*/}" in sshd) ;; *) echo "pid $pid is not sshd; not killing it" >&2; exit 3;; esac
kill "$pid"
"""


def _ere_escape(text):
    """Escape POSIX ERE metacharacters only (unlike re.escape, leaves '-'/' ' untouched)."""
    return re.sub(r"([\\.^$*+?()[\]{}|])", r"\\\1", text)


def sshd_listener_pattern(prefix=TERMUX_PREFIX):
    """POSIX ERE matching the sshd listener cmdline (bare, re-exec'd, or setproctitle), not sshd-session or session children."""
    return "^((%s/bin/)?sshd( |$)|sshd: (.* )?\\[listener\\]( |$))" % _ere_escape(prefix)


def _prefix_line(prefix):
    return "PREFIX=%s\n" % shlex.quote(prefix)


def stale_check_script(prefix=TERMUX_PREFIX, proc="/proc", stat_cmd="stat"):
    """Read-only shell script printing the two-line verdict for ``prefix``."""
    return (
        _prefix_line(prefix)
        + "PROC=%s\nSTATCMD=%s\n" % (shlex.quote(proc), shlex.quote(stat_cmd))
        + _CHECK_BODY
    )


def retire_bare_listener_script(prefix=TERMUX_PREFIX, proc="/proc"):
    """Shell script killing exactly the pidfile's listener (never `pkill -x sshd`: before OpenSSH
    9.8 the per-connection children are named sshd too, and killing them drops live sessions)."""
    return _prefix_line(prefix) + "PROC=%s\n" % shlex.quote(proc) + _RETIRE_BODY


def restart_script(prefix=TERMUX_PREFIX):
    """Shell script restarting the runit-supervised sshd (exit 3: not supervised)."""
    return _prefix_line(prefix) + _RESTART_BODY


class Verdict(object):
    """Parsed output of :func:`stale_check_script`."""

    def __init__(self, state, reason, supervised):
        self.state = state
        self.reason = reason
        self.supervised = supervised

    @property
    def stale(self):
        return self.state == "stale"

    @property
    def fresh(self):
        return self.state == "fresh"

    def describe(self):
        return ("%s %s" % (self.state, self.reason)).strip()

    def __repr__(self):
        return "Verdict(%r, %r, supervised=%r)" % (self.state, self.reason, self.supervised)


def parse_verdict(output):
    """Parse the script output; anything unrecognised is ``unknown`` (never stale)."""
    lines = [line.strip() for line in (output or "").replace("\r", "").splitlines() if line.strip()]
    state, reason, supervised = "unknown", "no-output", False
    for line in lines:
        if line.startswith("supervised="):
            supervised = line == "supervised=yes"
            continue
        word, _, rest = line.partition(" ")
        if word in ("fresh", "stale", "unknown"):
            state, reason = word, rest.strip()
    return Verdict(state, reason, supervised)
