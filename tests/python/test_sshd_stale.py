"""The stale-sshd-listener check (module_utils/sshd_stale.py) run for real under bash.

p7a, 2026-11-21: an openssh upgrade replaced sshd under its running listener, which then reset
every login (`kex_exchange_identification`). The check reads /proc and compares the exe link and
`dev:inode` against `$PREFIX/bin/sshd`, so these tests inject a fake /proc tree (`proc=`), optional
fake `stat` (`stat_cmd=`), and a fake `sv` under the fake PREFIX.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

_UTILS = Path(__file__).resolve().parents[2] / "ansible_collections/stayturgid/termux/plugins/module_utils"
sys.path.insert(0, str(_UTILS))

import sshd_stale as ss  # noqa: E402


class Phone:
    """A fake Termux prefix plus /proc, with one sshd listener unless told otherwise."""

    def __init__(self, tmp_path: Path):
        self.root = tmp_path
        self.prefix = tmp_path / "usr"
        self.proc = tmp_path / "proc"
        (self.prefix / "var/run").mkdir(parents=True)
        (self.prefix / "bin").mkdir()
        (self.prefix / "libexec").mkdir()
        self.bin_sshd = self.prefix / "bin/sshd"
        self.bin_sshd.write_bytes(b"sshd-v1")
        self.bin_sshd.chmod(0o755)
        self.session_bin = self.prefix / "libexec/sshd-session"
        self.session_bin.write_bytes(b"session-v1")
        self.session_bin.chmod(0o755)
        self.proc.mkdir()
        self.sv_log = tmp_path / "sv.log"
        self.stat_fails = ""  # "", "exe", or "binary": which `stat` call the stub refuses
        self.supervised = True
        self.sv_pid = 4242  # the pid runsv reports for its sshd
        self.sv_restart_rc = 0

    def listener(self, pid=4242, *, exe=None, argv0="sshd", pidfile=True):
        d = self.proc / str(pid)
        d.mkdir(exist_ok=True)
        (d / "cmdline").write_bytes(("%s\0-D\0-e\0" % argv0).encode())
        exe_link = d / "exe"
        if exe_link.exists() or exe_link.is_symlink():
            exe_link.unlink()
        exe_link.symlink_to(exe or str(self.bin_sshd))
        if pidfile:
            (self.prefix / "var/run/sshd.pid").write_text("%d\n" % pid)

    def _stat_cmd(self):
        if not self.stat_fails:
            return "stat"
        stat = self.root / "fakestat"
        if self.stat_fails == "exe":
            body = 'case "$*" in */exe) exit 1;; *) exec stat "$@";; esac\n'
        else:
            body = 'case "$*" in */bin/sshd) exit 1;; *) exec stat "$@";; esac\n'
        stat.write_text("#!/bin/sh\n" + body)
        stat.chmod(0o755)
        return str(stat)

    def _write_sv(self):
        sv = self.prefix / "bin/sv"
        sv.write_text(
            "#!/bin/sh\n"
            'echo "$SVDIR $*" >> %s\n'
            'case "$1" in status) echo "run: sshd: (pid %d) 5s; run: log: (pid 9) 5s"; exit %d;; restart) exit %d;; esac\n'
            % (self.sv_log, self.sv_pid, 0 if self.supervised else 1, self.sv_restart_rc)
        )
        sv.chmod(0o755)

    def run(self, script):
        self._write_sv()
        return subprocess.run(
            ["bash", "-c", script],
            env={"PATH": os.environ["PATH"]},
            text=True,
            capture_output=True,
            check=False,
        )

    def verdict(self):
        proc = self.run(ss.stale_check_script(str(self.prefix), proc=str(self.proc), stat_cmd=self._stat_cmd()))
        assert proc.returncode == 0, proc.stderr
        return ss.parse_verdict(proc.stdout)


@pytest.fixture
def phone(tmp_path):
    return Phone(tmp_path)


def test_listener_matching_bin_sshd_inode_is_fresh(phone):
    phone.listener()
    v = phone.verdict()
    assert v.fresh and v.supervised
    assert not v.stale


def test_chmod_and_touch_never_mark_healthy_listener_stale(phone):
    phone.listener()
    phone.supervised = False
    os.chmod(phone.bin_sshd, 0o750)
    os.utime(phone.bin_sshd, (2_000_000, 2_000_000))
    os.chmod(phone.session_bin, 0o750)
    os.utime(phone.session_bin, (2_000_000, 2_000_000))
    v = phone.verdict()
    assert v.fresh and not v.stale and not v.supervised


def test_replaced_binary_with_different_inode_is_stale(phone):
    old_bin = phone.root / "sshd-old"
    old_bin.write_bytes(b"sshd-v1")
    phone.listener(exe=str(old_bin))
    v = phone.verdict()
    assert v.stale and v.reason == "binary-replaced"
    assert v.supervised


def test_a_deleted_exe_is_stale_even_when_bin_sshd_exists(phone):
    # p7a: /proc/PID/exe was `.../bin/sshd.dpkg-tmp (deleted)`.
    phone.listener(exe="%s/bin/sshd.dpkg-tmp (deleted)" % phone.prefix)
    v = phone.verdict()
    assert v.stale and v.reason == "deleted-exe"


def test_a_listener_that_reexeced_under_its_full_path_is_still_recognised(phone):
    phone.listener(argv0=str(phone.bin_sshd))
    assert phone.verdict().fresh


@pytest.mark.parametrize("supervised", [True, False])
def test_supervision_is_reported_either_way(phone, supervised):
    phone.supervised = supervised
    old_bin = phone.root / "sshd-old"
    old_bin.write_bytes(b"sshd-v1")
    phone.listener(exe=str(old_bin))
    v = phone.verdict()
    assert v.stale and v.supervised is supervised
    assert "%s/var/service status sshd" % phone.prefix in phone.sv_log.read_text()


def test_a_bare_stale_listener_beside_a_runsv_with_its_own_sshd_is_not_supervised(phone):
    # runsv runs, but its sshd (pid 7777) is not the pidfile's listener (4242): `sv restart`
    # would leave the stale bare one running.
    phone.sv_pid = 7777
    old_bin = phone.root / "sshd-old"
    old_bin.write_bytes(b"sshd-v1")
    phone.listener(exe=str(old_bin))
    v = phone.verdict()
    assert v.stale and v.supervised is False


def test_retire_script_kills_only_the_verified_pidfile_pid(phone):
    phone.listener(pid=os.getpid())
    script = 'kill() { echo "$@" > %s/killed; }\n' % phone.root + ss.retire_bare_listener_script(
        str(phone.prefix), proc=str(phone.proc)
    )
    proc = phone.run(script)
    assert proc.returncode == 0, proc.stderr
    assert (phone.root / "killed").read_text().strip() == str(os.getpid())


@pytest.mark.parametrize("pidfile_text", ["", "abc", "12 34"])
def test_retire_script_refuses_a_bad_pidfile(phone, pidfile_text):
    (phone.prefix / "var/run/sshd.pid").write_text(pidfile_text)
    proc = phone.run(ss.retire_bare_listener_script(str(phone.prefix), proc=str(phone.proc)))
    assert proc.returncode == 3 and "not killing" in proc.stderr


def test_retire_script_refuses_a_pid_that_is_not_sshd(phone):
    phone.listener(pid=os.getpid(), argv0="python3")
    proc = phone.run(ss.retire_bare_listener_script(str(phone.prefix), proc=str(phone.proc)))
    assert proc.returncode == 3 and "not sshd" in proc.stderr


def test_no_pidfile_is_unknown_never_stale(phone):
    phone.listener(pidfile=False)
    v = phone.verdict()
    assert v.state == "unknown" and v.reason == "no-pidfile" and not v.stale


def test_pid_that_is_gone_is_unknown(phone):
    (phone.prefix / "var/run/sshd.pid").write_text("999\n")
    v = phone.verdict()
    assert v.state == "unknown" and v.reason == "pid-gone"


def test_a_reused_pid_that_is_not_sshd_is_unknown(phone):
    phone.listener(argv0="logcat")
    v = phone.verdict()
    assert v.state == "unknown" and v.reason == "pid-not-sshd"


def test_unreadable_exe_is_unknown_not_stale(phone):
    phone.listener()
    (phone.proc / "4242/exe").unlink()
    v = phone.verdict()
    assert v.state == "unknown" and v.reason == "exe-unreadable"


def test_unreadable_exe_stat_is_unknown(phone):
    phone.listener()
    phone.stat_fails = "exe"
    v = phone.verdict()
    assert v.state == "unknown" and v.reason == "exe-stat-unreadable" and not v.stale


def test_missing_binary_id_is_unknown(phone):
    phone.listener()
    phone.stat_fails = "binary"
    v = phone.verdict()
    assert v.state == "unknown" and v.reason == "no-binary-id" and not v.stale


def test_restart_script_restarts_through_sv_when_supervised(phone):
    phone.listener()
    proc = phone.run(ss.restart_script(str(phone.prefix)))
    assert proc.returncode == 0, proc.stderr
    log = phone.sv_log.read_text().splitlines()
    assert "%s/var/service restart sshd" % phone.prefix in log


def test_restart_script_refuses_an_unsupervised_listener(phone):
    phone.supervised = False
    proc = phone.run(ss.restart_script(str(phone.prefix)))
    assert proc.returncode == 3
    assert "not supervised" in proc.stderr
    assert "restart sshd" not in phone.sv_log.read_text()


def test_restart_script_reports_sv_failure(phone):
    phone.sv_restart_rc = 1
    assert phone.run(ss.restart_script(str(phone.prefix))).returncode == 1


def test_prefix_and_test_args_are_quoted_without_env_seams():
    script = ss.stale_check_script("/odd path/usr", proc="/my proc", stat_cmd="/my stat")
    assert script.startswith("PREFIX='/odd path/usr'\nPROC='/my proc'\nSTATCMD='/my stat'\n")
    assert "STAYTURGID_PROC" not in script
    assert "STAYTURGID_STAT" not in script
    assert ss.restart_script("/odd path/usr").startswith("PREFIX='/odd path/usr'\n")
    assert ss.retire_bare_listener_script("/odd path/usr", proc="/my proc").startswith(
        "PREFIX='/odd path/usr'\nPROC='/my proc'\n"
    )


@pytest.mark.parametrize("script", [ss.stale_check_script(), ss.restart_script(), ss.retire_bare_listener_script()])
def test_scripts_parse_as_bash(script):
    proc = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True, check=False)
    assert proc.returncode == 0, proc.stderr


def test_the_check_script_never_writes_or_kills():
    body = ss.stale_check_script()
    for word in ("kill", "rm ", "> /", ">>", "restart", "mv "):
        assert word not in body, word


@pytest.mark.parametrize(
    ("output", "state", "reason", "supervised"),
    [
        ("fresh\nsupervised=yes\n", "fresh", "", True),
        ("stale deleted-exe\nsupervised=no\n", "stale", "deleted-exe", False),
        ("stale binary-replaced\nsupervised=no\n", "stale", "binary-replaced", False),
        ("unknown no-pidfile\r\nsupervised=yes\r\n", "unknown", "no-pidfile", True),
        ("", "unknown", "no-output", False),
        ("sshd: error: something odd\n", "unknown", "no-output", False),
        ("stale older-than-binary\n", "stale", "older-than-binary", False),
    ],
)
def test_parse_verdict(output, state, reason, supervised):
    v = ss.parse_verdict(output)
    assert (v.state, v.reason, v.supervised) == (state, reason, supervised)


def test_sshd_session_only_replacement_stays_fresh_and_is_documented(phone):
    phone.listener()
    phone.session_bin.unlink()
    phone.session_bin.write_bytes(b"session-v2")
    phone.session_bin.chmod(0o755)
    v = phone.verdict()
    assert v.fresh and not v.stale
    assert "sshd-session" in ss.__doc__
    assert "Residual gap" in ss.__doc__


@pytest.mark.parametrize(
    ("cmdline", "expected"),
    [
        ("sshd", True),
        ("sshd -D -e", True),
        ("/data/data/com.termux/files/usr/bin/sshd -D -e", True),
        ("sshd: /data/data/com.termux/files/usr/bin/sshd [listener] 0 of 10-100 startups", True),
        ("sshd: [listener] 0 of 10-100 startups", True),
        ("sshd-session: u0_a601@pts/0", False),
        ("sshd-session: u0_a601 [priv]", False),
        ("sshd-session: /data/data/com.termux/files/usr/bin/sshd [listener]", False),
        ("sshd-auth: u0_a601 [net]", False),
        ("sshd: u0_a601 [priv]", False),
        ("sshd: u0_a601 [net]", False),
        ("sshd: u0_a601@pts/0", False),
    ],
)
def test_sshd_listener_pattern_matches_setproctitle_and_excludes_children(cmdline, expected):
    import re

    pat = ss.sshd_listener_pattern("/data/data/com.termux/files/usr")
    assert bool(re.search(pat, cmdline)) is expected
