"""scripts/ci/agent_release.py: rolling version, tag and prune rules of the agent release workflow."""

import argparse
import ast
import base64
import errno
import hashlib
import importlib.util
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("agent_release", ROOT / "scripts/ci/agent_release.py")
assert SPEC and SPEC.loader
agent_release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent_release)
WORKFLOW = ROOT / ".github/workflows/agent-release.yml"


def test_first_rolling_build_is_newer_than_the_hand_made_release():
    # agent-v0.9.19 is versionCode 37; run 1 of the new workflow must already beat it.
    assert agent_release.version_code(1) > 37


def test_version_code_rises_with_every_run_and_name_carries_code_and_sha():
    assert agent_release.version_code(8) == agent_release.version_code(7) + 1
    assert agent_release.version_name(108, "0123456789abcdef") == "0.9.108+01234567"


def test_tag_round_trips_and_ignores_other_streams():
    assert agent_release.tag_for(108) == "agent-r108"
    assert agent_release.code_of_tag("agent-r108") == 108
    for other in ("agent-v0.9.19", "agent-ci-0.9.19-cdd76c47", "agent-r", "agent-r1x", "ops-v1.0"):
        assert agent_release.code_of_tag(other) is None


def test_prune_keeps_the_newest_ten_by_version_code_not_by_text_order():
    tags = [f"agent-r{n}" for n in range(99, 111)]
    tags += ["agent-v0.9.19", "agent-ci-0.9.19-cdd76c47", "stayturgid.fleet-1.0.0"]
    # As text 99 sorts after 110; by code it is the oldest of twelve.
    assert agent_release.releases_to_prune(tags) == ["agent-r100", "agent-r99"]
    assert agent_release.releases_to_prune(tags[:10]) == []
    assert agent_release.releases_to_prune(["agent-v0.9.19"] * 30) == []


def test_newest_code_ignores_other_streams():
    assert agent_release.newest_code(["agent-v0.9.19", "agent-r120", "agent-r7"]) == 120
    assert agent_release.newest_code(["agent-v0.9.19"]) == 0


def test_signer_constant_matches_the_local_fallback_signer():
    fetch = (ROOT / "control/tools/native-agent/ci_fetch_sign.py").read_text(encoding="utf-8")
    assert f'SIGNER_SHA256 = "{agent_release.SIGNER_SHA256}"' in fetch


def _workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_workflow_never_runs_on_pull_requests_or_other_branches():
    workflow = _workflow()
    triggers = workflow[True]  # PyYAML reads the bare key `on` as the boolean True
    assert set(triggers) == {"push", "workflow_dispatch"}
    assert triggers["push"]["branches"] == ["master"]
    assert "device/native-agent/**" in triggers["push"]["paths"]
    assert workflow["permissions"] == {}


def test_only_the_sign_job_sees_the_signing_secrets_and_only_build_runs_gradle():
    jobs = _workflow()["jobs"]
    assert set(jobs) == {"build", "check", "sign", "verify", "release"}
    for name, job in jobs.items():
        dumped = yaml.safe_dump(job)
        assert ("secrets." in dumped) == (name == "sign"), name
        assert ("gradlew" in dumped) == (name == "build"), name
    sign_job = yaml.safe_dump(jobs["sign"])
    for name in agent_release.SECRET_ENV.values():
        assert f"secrets.{name}" in sign_job
    assert sign_job.count("secrets.") == len(agent_release.SECRET_ENV) == 3
    assert jobs["sign"]["environment"] == "agent-release"
    assert "environment" not in jobs["check"] and "environment" not in jobs["release"]


def test_the_key_and_the_write_token_never_share_a_job():
    jobs = _workflow()["jobs"]
    writers = [n for n, j in jobs.items() if "write" in (j.get("permissions") or {}).values()]
    assert writers == ["release"]
    assert jobs["sign"]["permissions"] == {"contents": "read"}
    assert jobs["build"]["permissions"] == {"contents": "read"}
    assert jobs["check"]["permissions"] == {"contents": "read"}
    for name, job in jobs.items():
        assert ("github.token" in yaml.safe_dump(job)) == (name == "release"), name


def test_jobs_run_in_the_order_check_sign_release_and_only_on_master():
    jobs = _workflow()["jobs"]
    assert jobs["check"]["needs"] == "build" and "refs/heads/master" in jobs["check"]["if"]
    assert "inputs.sign" in jobs["check"]["if"]
    # a skipped check skips the rest: each job needs the one before it
    assert (
        "check" in jobs["sign"]["needs"] and "sign" in jobs["verify"]["needs"] and "verify" in jobs["release"]["needs"]
    )
    assert "sign" not in jobs["release"]["needs"]  # the token job never runs unless verify approved a digest
    assert "inputs.sign" in jobs["check"]["if"]


def test_the_token_job_parses_nothing_and_publishes_only_the_approved_digest():
    text = (ROOT / "scripts/ci/agent_release.py").read_text(encoding="utf-8")
    release_cmd = text[text.index("def cmd_release") : text.index("def main")]
    for parser in ("apk_badging", "check_signer", "check_badging"):
        assert parser not in release_cmd
    assert "args.sha256" in release_cmd
    jobs = _workflow()["jobs"]
    assert "--sha256" in yaml.safe_dump(jobs["release"]) and "needs.verify.outputs.sha256" in yaml.safe_dump(
        jobs["release"]
    )


def test_signing_job_signs_and_parses_nothing():
    text = (ROOT / "scripts/ci/agent_release.py").read_text(encoding="utf-8")
    sign_cmd = text[text.index("def cmd_sign") : text.index("def gh_json")]
    assert "apk_badging" not in sign_cmd and "check_signer" not in sign_cmd and "check_badging" not in sign_cmd


def test_branch_dispatches_cannot_replace_a_pending_master_release():
    group = _workflow()["concurrency"]["group"]
    assert "refs/heads/master" in group and "format(" in group
    # a master dispatch that does not publish (sign=false) must not share the publishing group either
    assert "inputs.sign" in group and "github.run_id" in group


def test_scrubbed_env_hides_every_signing_secret(monkeypatch):
    for name in agent_release.SECRET_ENV.values():
        monkeypatch.setenv(name, "x")
    monkeypatch.setenv("GH_TOKEN", "t")
    env = agent_release.scrubbed_env({"AGENT_STORE_PASS": "p"})
    assert not set(agent_release.SECRET_ENV.values()) & env.keys()
    assert env["GH_TOKEN"] == "t" and env["AGENT_STORE_PASS"] == "p"


def test_a_draft_or_asset_less_release_is_not_complete():
    ok = {"tag_name": "agent-r101", "draft": False, "assets": [{"name": "app-release.apk"}]}
    assert agent_release.is_complete(ok)
    assert not agent_release.is_complete({**ok, "draft": True})
    assert not agent_release.is_complete({**ok, "assets": []})
    assert not agent_release.is_complete({**ok, "assets": [{"name": "other.apk"}]})
    assert not agent_release.is_complete({**ok, "assets": [{"name": "app-release.apk"}, {"name": "x"}]})


def test_actions_in_the_workflow_are_pinned_by_commit():
    uses = re.findall(r"uses:\s*(\S+)", WORKFLOW.read_text(encoding="utf-8"))
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref


def test_workflow_hands_gradle_the_rolling_version():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "AGENT_VERSION_CODE" in text and "AGENT_VERSION_NAME" in text
    gradle = (ROOT / "device/native-agent/app/build.gradle.kts").read_text(encoding="utf-8")
    assert 'System.getenv("AGENT_VERSION_CODE")' in gradle
    assert 'System.getenv("AGENT_VERSION_NAME")' in gradle


def test_release_asset_name_is_the_one_bootstrap_apks_matches():
    defaults = yaml.safe_load(
        (ROOT / "ansible_collections/stayturgid/android_common/roles/bootstrap_apks/defaults/main.yml").read_text(
            encoding="utf-8"
        )
    )
    agent = next(a for a in defaults["stayturgid_bootstrap_apks"] if a["id"] == "org.stayturgid.agent")
    assert agent["gh_pattern"] == agent_release.ASSET_NAME
    assert agent["gh_tag_prefix"] == agent_release.TAG_PREFIX
    assert agent["signer_sha256"] == agent_release.SIGNER_SHA256


def test_sign_refuses_to_run_without_the_secrets(monkeypatch, tmp_path):
    for name in agent_release.SECRET_ENV.values():
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(SystemExit) as exc:
        agent_release.sign(tmp_path / "in.apk", tmp_path / "out.apk")
    assert "STAYTURGID_AGENT_KEYSTORE_B64" in str(exc.value)
    assert not list(tmp_path.glob("*.jks"))


def _fake_release_world(monkeypatch, tmp_path, releases, *, tag_sha=None):
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setenv("GITHUB_RUN_ID", "9")
    apk = tmp_path / "app-release.apk"
    apk.write_bytes(b"signed")
    calls = []
    monkeypatch.setattr(agent_release, "all_releases", lambda repo: releases)
    monkeypatch.setattr(agent_release, "run", lambda argv, **kw: calls.append(argv))
    if tag_sha is not None:
        monkeypatch.setattr(
            agent_release, "_run_process", lambda *a, **k: subprocess.CompletedProcess(a, 0, tag_sha + "\n", "")
        )
    else:
        monkeypatch.setattr(
            agent_release,
            "_run_process",
            lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "gh: Not Found (HTTP 404)"),
        )
    return apk, calls


def _rel(code, draft=False, assets=("app-release.apk",)):
    return {"tag_name": f"agent-r{code}", "draft": draft, "assets": [{"name": n} for n in assets]}


def test_verify_binds_the_apk_to_its_tag(monkeypatch, tmp_path, capsys):
    apk = tmp_path / "app-release.apk"
    apk.write_bytes(b"signed")
    monkeypatch.setattr(agent_release, "check_signer", lambda path: None)
    monkeypatch.setattr(agent_release, "apk_badging", lambda path: ("org.stayturgid.agent", 101))
    agent_release.cmd_verify(argparse.Namespace(apk=str(apk), code=101))
    assert capsys.readouterr().out.strip() == "sha256=" + hashlib.sha256(b"signed").hexdigest()
    monkeypatch.setattr(agent_release, "apk_badging", lambda path: ("org.stayturgid.agent", 99))
    with pytest.raises(SystemExit, match="versionCode 99, expected 101"):
        agent_release.cmd_verify(argparse.Namespace(apk=str(apk), code=101))
    monkeypatch.setattr(agent_release, "apk_badging", lambda path: ("com.evil", 101))
    with pytest.raises(SystemExit, match="package"):
        agent_release.cmd_verify(argparse.Namespace(apk=str(apk), code=101))
    monkeypatch.setattr(agent_release, "check_signer", lambda path: (_ for _ in ()).throw(SystemExit("bad signer")))
    with pytest.raises(SystemExit, match="bad signer"):
        agent_release.cmd_verify(argparse.Namespace(apk=str(apk), code=101))


def _args(apk, code=101, sha=None):
    digest = sha or hashlib.sha256(Path(apk).read_bytes()).hexdigest()
    return argparse.Namespace(apk=str(apk), code=code, sha256=digest)


def test_release_publishes_only_the_approved_file(monkeypatch, tmp_path):
    apk, calls = _fake_release_world(monkeypatch, tmp_path, [])
    with pytest.raises(SystemExit, match="not the .* the verify job approved"):
        agent_release.cmd_release(_args(apk, sha="0" * 64))
    assert calls == []


def test_release_refuses_a_tag_that_already_points_at_another_commit(monkeypatch, tmp_path):
    apk, calls = _fake_release_world(monkeypatch, tmp_path, [], tag_sha="b" * 40)
    with pytest.raises(SystemExit, match="already points at"):
        agent_release.cmd_release(_args(apk))
    assert calls == []
    apk, calls = _fake_release_world(monkeypatch, tmp_path, [], tag_sha="a" * 40)  # the same commit: fine
    agent_release.cmd_release(_args(apk))
    assert any(c[:3] == ["gh", "release", "create"] for c in calls)


def test_release_never_deletes_or_moves_a_tag(monkeypatch, tmp_path):
    # An incomplete published release is replaced, and the oldest are pruned; neither touches git tags.
    existing = [_rel(code) for code in range(101, 90, -1)]
    apk, calls = _fake_release_world(monkeypatch, tmp_path, [_rel(101, assets=())] + existing[1:])
    agent_release.cmd_release(_args(apk))
    assert not any("--cleanup-tag" in c for c in calls)
    verbs = [c[2] for c in calls if c[:2] == ["gh", "release"]]
    assert verbs[0] == "delete" and verbs[1] == "create"
    assert calls[0][3] == "agent-r101"


def test_release_refuses_a_downgrade_and_skips_a_finished_release(monkeypatch, tmp_path):
    apk, calls = _fake_release_world(monkeypatch, tmp_path, [_rel(105)])
    with pytest.raises(SystemExit, match="older than"):
        agent_release.cmd_release(_args(apk))
    apk, calls = _fake_release_world(monkeypatch, tmp_path, [_rel(101)])
    agent_release.cmd_release(_args(apk))
    assert calls == []


def _mk_val(*parts: str) -> str:
    return "".join(parts)


def _set_fake_signing_env(monkeypatch, tmp_path, *, payload=b"fake-keystore-bytes", alias="custom-alias-99"):
    ks_b64 = base64.b64encode(payload).decode("ascii")
    ks_pass = _mk_val("ks", "-synth-", "alpha", "-42")
    key_pass = _mk_val("key", "-synth-", "beta", "-99")
    gh_tok = _mk_val("gh", "synth_", "tok_", "778899")
    monkeypatch.setenv(agent_release.SECRET_ENV["keystore"], ks_b64)
    monkeypatch.setenv(agent_release.SECRET_ENV["store_password"], ks_pass)
    monkeypatch.setenv(agent_release.SECRET_ENV["key_password"], key_pass)
    monkeypatch.setenv("AGENT_KEY_ALIAS", alias)
    monkeypatch.setenv("GH_TOKEN", gh_tok)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    return ks_b64, ks_pass, key_pass, alias, gh_tok


def test_no_prod_assert_or_isinstance_on_primitives():
    source = (ROOT / "scripts/ci/agent_release.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    asserts = [node for node in ast.walk(tree) if type(node) is ast.Assert]
    assert asserts == []
    primitive_names = {"bool", "int", "float", "str", "bytes", "bytearray", "list", "dict", "tuple", "set", "object"}
    bad_isinstance = []
    for node in ast.walk(tree):
        if type(node) is ast.Call and type(node.func) is ast.Name and node.func.id == "isinstance":
            if len(node.args) >= 2:
                arg2 = node.args[1]
                if type(arg2) is ast.Name and arg2.id in primitive_names:
                    bad_isinstance.append(node.lineno)
                elif type(arg2) is ast.Tuple:
                    for elt in arg2.elts:
                        if type(elt) is ast.Name and elt.id in primitive_names:
                            bad_isinstance.append(node.lineno)
    assert bad_isinstance == []


def test_sign_writes_private_keystore_fchmod_before_fsync_and_wipes(monkeypatch, tmp_path):
    unsigned = tmp_path / "in.apk"
    unsigned.write_bytes(b"unsigned-apk")
    signed = tmp_path / "out.apk"
    payload = b"K" * 128
    _ks_b64, ks_pass, key_pass, alias, gh_tok = _set_fake_signing_env(monkeypatch, tmp_path, payload=payload)

    events = []
    real_open = os.open
    real_fchmod = os.fchmod
    real_fsync = os.fsync
    real_mkdir = os.mkdir
    real_unlink = os.unlink
    captured_ks_fd = []
    captured_dir_info = []
    captured_call = {}

    def spy_mkdir(path, mode=0o777, *, dir_fd=None):
        captured_dir_info.append((path, mode, dir_fd))
        return real_mkdir(path, mode, dir_fd=dir_fd)

    def spy_open(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if str(path) == "agent-release.jks" and (flags & os.O_CREAT):
            assert dir_fd is not None
            assert flags & os.O_NOFOLLOW
            if hasattr(os, "O_CLOEXEC"):
                assert flags & os.O_CLOEXEC
            assert (mode & 0o777) == 0o600
            captured_ks_fd.append(fd)
            events.append(("create", fd))
        return fd

    def spy_fchmod(fd, mode):
        events.append(("fchmod", fd, mode))
        return real_fchmod(fd, mode)

    def spy_fsync(fd):
        events.append(("fsync", fd))
        return real_fsync(fd)

    def spy_unlink(path, *, dir_fd=None):
        if str(path) == "agent-release.jks":
            assert dir_fd is not None
            events.append(("unlink", path))
        return real_unlink(path, dir_fd=dir_fd)

    def fake_run(argv, *, env=None, secrets=(), **_kw):
        captured_call["argv"] = argv
        captured_call["env"] = env
        ks_path = Path(argv[argv.index("--ks") + 1])
        assert ks_path.read_bytes() == payload
        assert stat.S_IMODE(os.stat(ks_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(ks_path.parent).st_mode) == 0o700
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(agent_release, "apksigner", lambda: "/opt/android/build-tools/35.0.0/apksigner")
    monkeypatch.setattr(agent_release, "run", fake_run)
    monkeypatch.setattr(os, "mkdir", spy_mkdir)
    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "fchmod", spy_fchmod)
    monkeypatch.setattr(os, "fsync", spy_fsync)
    monkeypatch.setattr(os, "unlink", spy_unlink)

    agent_release.sign(unsigned, signed)

    assert len(captured_dir_info) == 1
    assert captured_dir_info[0][1] == 0o700
    assert captured_dir_info[0][2] is not None
    ks_fd = captured_ks_fd[0]
    fchmod_idx = events.index(("fchmod", ks_fd, 0o600))
    fsync_idx = events.index(("fsync", ks_fd))
    assert fchmod_idx < fsync_idx
    assert ("unlink", "agent-release.jks") in events

    argv = captured_call["argv"]
    assert argv[:3] == ["/opt/android/build-tools/35.0.0/apksigner", "sign", "--ks"]
    assert argv[argv.index("--ks-key-alias") + 1] == alias
    assert argv[argv.index("--ks-pass") + 1] == "env:AGENT_STORE_PASS"
    assert argv[argv.index("--key-pass") + 1] == "env:AGENT_KEY_PASS"
    assert argv[argv.index("--out") + 1] == str(signed)
    assert argv[-1] == str(unsigned)

    env = captured_call["env"]
    assert env["AGENT_STORE_PASS"] == ks_pass
    assert env["AGENT_KEY_PASS"] == key_pass
    assert gh_tok not in env.values()
    assert not set(agent_release.SECRET_ENV.values()) & env.keys()
    assert list(tmp_path.glob("stayturgid-ks-*")) == []


@pytest.mark.parametrize("ignored_errno", [errno.EINVAL, errno.EROFS, errno.ENOTSUP])
def test_fsync_dir_fd_tolerates_expected_errnos(monkeypatch, ignored_errno):
    def fail_fsync(_fd):
        raise OSError(ignored_errno, "unsupported")

    monkeypatch.setattr(os, "fsync", fail_fsync)
    agent_release._fsync_dir_fd(3)


def test_fsync_dir_fd_raises_unexpected_errno(monkeypatch):
    def fail_fsync(_fd):
        raise OSError(errno.EIO, "io error")

    monkeypatch.setattr(os, "fsync", fail_fsync)
    with pytest.raises(OSError):
        agent_release._fsync_dir_fd(3)


def test_sign_wipes_file_before_unlink_and_scrubs_secrets_on_failure(monkeypatch, tmp_path):
    unsigned = tmp_path / "in.apk"
    unsigned.write_bytes(b"unsigned")
    signed = tmp_path / "out.apk"
    ks_b64, ks_pass, key_pass, alias, gh_tok = _set_fake_signing_env(monkeypatch, tmp_path, payload=b"S" * 64)
    seen_before_unlink = []
    real_unlink = os.unlink

    def spy_unlink(path, *, dir_fd=None):
        if str(path) == "agent-release.jks" and dir_fd is not None:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
            try:
                seen_before_unlink.append(os.read(fd, 128))
            finally:
                os.close(fd)
        return real_unlink(path, dir_fd=dir_fd)

    def failing_run(argv, *, env=None, secrets=(), **_kw):
        msg = f"fail {ks_pass} {key_pass} {alias} {gh_tok} {ks_b64}"
        raise RuntimeError(msg)

    monkeypatch.setattr(os, "unlink", spy_unlink)
    monkeypatch.setattr(agent_release, "apksigner", lambda: "/opt/android/build-tools/35.0.0/apksigner")
    monkeypatch.setattr(agent_release, "run", failing_run)

    with pytest.raises(RuntimeError) as exc:
        agent_release.sign(unsigned, signed)
    text = str(exc.value)
    for secret in (ks_pass, key_pass, alias, gh_tok, ks_b64):
        assert secret not in text
    assert seen_before_unlink == [b"\x00" * 64]
    assert list(tmp_path.glob("stayturgid-ks-*")) == []


def test_sign_rejects_bad_base64_and_bad_alias_without_echo(monkeypatch, tmp_path):
    unsigned = tmp_path / "in.apk"
    unsigned.write_bytes(b"unsigned")
    signed = tmp_path / "out.apk"
    _set_fake_signing_env(monkeypatch, tmp_path)

    bad_b64 = "not!valid!base64!payload"
    monkeypatch.setenv(agent_release.SECRET_ENV["keystore"], bad_b64)
    with pytest.raises(ValueError) as exc:
        agent_release.sign(unsigned, signed)
    assert bad_b64 not in str(exc.value)

    bad_pad = "YWJj" + "!"
    monkeypatch.setenv(agent_release.SECRET_ENV["keystore"], bad_pad)
    with pytest.raises(ValueError):
        agent_release.sign(unsigned, signed)

    _set_fake_signing_env(monkeypatch, tmp_path)
    monkeypatch.setenv(agent_release.SECRET_ENV["keystore"], "A" * (agent_release.MAX_KEYSTORE_B64_BYTES + 4))
    with pytest.raises(ValueError, match="maximum size"):
        agent_release.sign(unsigned, signed)

    _set_fake_signing_env(monkeypatch, tmp_path, alias="-evil-flag")
    with pytest.raises(ValueError) as exc:
        agent_release.sign(unsigned, signed)
    assert "-evil-flag" not in str(exc.value)


def test_sign_and_apk_paths_reject_symlinks_fifo_leading_dash_and_same_file(monkeypatch, tmp_path):
    unsigned = tmp_path / "in.apk"
    unsigned.write_bytes(b"unsigned")
    link = tmp_path / "link.apk"
    link.symlink_to(unsigned)
    fifo = tmp_path / "pipe.apk"
    os.mkfifo(fifo)
    signed = tmp_path / "out.apk"
    _set_fake_signing_env(monkeypatch, tmp_path)
    monkeypatch.setattr(agent_release, "apksigner", lambda: "/opt/android/build-tools/35.0.0/apksigner")
    monkeypatch.setattr(agent_release, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))

    with pytest.raises(ValueError, match="symlink"):
        agent_release.sign(link, signed)
    with pytest.raises(ValueError, match="regular file"):
        agent_release.sign(fifo, signed)
    with pytest.raises(ValueError, match="leading -"):
        agent_release.sign(tmp_path / "-bad.apk", signed)
    with pytest.raises(ValueError, match="invalid characters"):
        agent_release.sign(Path(str(unsigned) + "\x00x"), signed)
    with pytest.raises(ValueError, match="differ"):
        agent_release.sign(unsigned, unsigned)

    signed.write_bytes(b"existing")
    out_link = tmp_path / "out_link.apk"
    out_link.symlink_to(signed)
    with pytest.raises(ValueError, match="symlink"):
        agent_release.sign(unsigned, out_link)

    hard = tmp_path / "hard.apk"
    os.link(signed, hard)
    with pytest.raises(ValueError, match="hard-linked"):
        agent_release.sign(unsigned, signed)

    with pytest.raises(ValueError, match="symlink"):
        agent_release.file_sha256(link)
    with pytest.raises(ValueError, match="regular file"):
        agent_release.file_sha256(fifo)


def test_apksigner_aapt2_and_check_signer_guards(monkeypatch, tmp_path):
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
    with pytest.raises(SystemExit, match="unset"):
        agent_release.apksigner()

    monkeypatch.setenv("ANDROID_HOME", "relative/sdk")
    with pytest.raises(SystemExit, match="absolute"):
        agent_release.apksigner()

    ver_dir = tmp_path / "build-tools" / "35.0.0"
    ver_dir.mkdir(parents=True)
    uni_dir = tmp_path / "build-tools" / "\u00b2.0"
    uni_dir.mkdir(parents=True)
    (uni_dir / "apksigner").write_text("#!/bin/sh\n", encoding="utf-8")
    os.chmod(uni_dir / "apksigner", 0o755)
    apksigner_bin = ver_dir / "apksigner"
    apksigner_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    os.chmod(apksigner_bin, 0o755)
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path))
    assert agent_release.apksigner() == str(apksigner_bin)

    with pytest.raises(SystemExit, match="aapt2"):
        agent_release.aapt2()

    apk = tmp_path / "app-release.apk"
    apk.write_bytes(b"apk")
    good_out = (
        f"Signer #1 certificate SHA-256 digest: {agent_release.SIGNER_SHA256}\n"
        "Signer #2 certificate SHA-256 digest: INVALID\n"
    )
    monkeypatch.setattr(agent_release, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, good_out, ""))
    with pytest.raises(SystemExit, match="fleet release certificate"):
        agent_release.check_signer(apk)


def test_run_process_bounds_timeout_bytes_and_replaces_utf8(monkeypatch):
    res = agent_release._run_process([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff\\xfe')"])
    assert res.returncode == 0
    assert res.stdout.startswith("ok\ufffd")

    with pytest.raises(TimeoutError):
        agent_release._run_process([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.15)

    with pytest.raises(ValueError, match="exceeded"):
        agent_release._run_process([sys.executable, "-c", "print('A' * 5000)"], max_bytes=1024)

    monkeypatch.setenv("STAYTURGID_ENV_SENTINEL", "must-not-inherit")
    empty_env_res = agent_release._run_process(
        [sys.executable, "-c", "import os; print('STAYTURGID_ENV_SENTINEL' in os.environ)"],
        env={},
    )
    assert empty_env_res.stdout.strip() == "False"


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, -0.5, 10**400, float("nan"), float("inf"), float("-inf"), 601, "10"],
)
def test_validate_timeout_rejects_bad_values(bad_timeout):
    with pytest.raises(ValueError):
        agent_release._validate_timeout(bad_timeout)


def test_scrubbed_env_home_validation_and_secret_rejection(monkeypatch, tmp_path):
    monkeypatch.delenv("HOME", raising=False)
    env = agent_release.scrubbed_env()
    assert env["HOME"].startswith("/")

    for bad_home in ["", "relative/home", "/opt/../escape", "~/unexpanded", "-dash", "/a\nb"]:
        monkeypatch.setenv("HOME", bad_home)
        with pytest.raises(ValueError):
            agent_release.scrubbed_env()

    monkeypatch.setenv("HOME", str(tmp_path))
    for bad_extra_home in ["/a\x00b", "/a\ud800b"]:
        with pytest.raises(ValueError):
            agent_release.scrubbed_env({"HOME": bad_extra_home})
    monkeypatch.setenv("AGENT_STORE_PASS", "stray-pw")
    monkeypatch.setenv("AGENT_KEY_PASS", "stray-kp")
    clean = agent_release.scrubbed_env(drop_token=True)
    assert "AGENT_STORE_PASS" not in clean
    assert "AGENT_KEY_PASS" not in clean
    assert "GH_TOKEN" not in clean

    with pytest.raises(ValueError, match="refusing"):
        agent_release.scrubbed_env({agent_release.SECRET_ENV["store_password"]: "nope"})
    with pytest.raises(ValueError, match="refusing"):
        agent_release.scrubbed_env({"GH_TOKEN": "nope"}, drop_token=True)


def test_gh_json_strict_preparse_guards(monkeypatch):
    def fake_run_with(stdout):
        monkeypatch.setattr(agent_release, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout, ""))

    fake_run_with("[" * 128 + "]" * 128)
    with pytest.raises(ValueError, match="objects"):
        agent_release.gh_json(["api", "x"])

    fake_run_with("[" * 129 + "]" * 129)
    with pytest.raises(ValueError, match="depth"):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"a": 1, "a": 2}]')
    with pytest.raises(ValueError, match="duplicate"):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"a": 1, "\\u0061": 2}]')
    with pytest.raises(ValueError, match="duplicate"):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"n": ' + "9" * 4301 + "}]")
    with pytest.raises(ValueError, match="digit"):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"n": 1e309}]')
    with pytest.raises(ValueError, match="non-finite"):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"n": NaN}]')
    with pytest.raises(ValueError):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"n": Infinity}]')
    with pytest.raises(ValueError):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"s": "\\uD800"}]')
    with pytest.raises(ValueError, match="surrogate"):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"s": "\ud800"}]')
    with pytest.raises(ValueError, match="surrogate"):
        agent_release.gh_json(["api", "x"])

    fake_run_with('[{"s": "\\uD83D\\uDE00"}]')
    assert agent_release.gh_json(["api", "x"]) == [{"s": "\U0001f600"}]

    fake_run_with('{"not": "list"}')
    with pytest.raises(ValueError, match="list"):
        agent_release.gh_json(["api", "x"])

    fake_run_with("[" + "1," * 100_005 + "1]")
    with pytest.raises(ValueError, match="node"):
        agent_release.gh_json(["api", "x"])

    fake_run_with("[" + '"a"' * 1 + " " * (agent_release.MAX_JSON_BYTES + 10) + "]")
    with pytest.raises(ValueError, match="bytes"):
        agent_release.gh_json(["api", "x"])


def test_validators_and_release_helpers():
    for bad_repo in ["-o/r", "o/-r", "o/..", "o/a..b", "o/r/extra", "no-slash", "o/r\n", "o/r\x00"]:
        with pytest.raises(ValueError):
            agent_release.all_releases(bad_repo)

    for bad_tag in ["-flag", "../escape", "a/b", "a\nb", "a\x00b", "a..b", ""]:
        with pytest.raises(ValueError):
            agent_release.check_tag_commit("o/r", bad_tag, "a" * 40)

    for bad_sha in ["A" * 40, "a" * 39, "g" * 40, "a" * 40 + "\n", ""]:
        with pytest.raises(ValueError):
            agent_release.check_tag_commit("o/r", "agent-r101", bad_sha)

    for bad_num in [True, False, 0, -1, agent_release.MAX_CODE]:
        with pytest.raises(ValueError):
            agent_release.version_code(bad_num)

    assert agent_release.code_of_tag("agent-r0") is None
    assert agent_release.code_of_tag("agent-r01") is None
    assert agent_release.code_of_tag("agent-r" + "9" * 5000) is None
    assert agent_release.code_of_tag("agent-r\u0661\u0660") is None

    with pytest.raises(ValueError):
        agent_release.releases_to_prune(["agent-r101"], keep=True)
    with pytest.raises(ValueError):
        agent_release.releases_to_prune(["agent-r101"], keep=-1)
    with pytest.raises(ValueError):
        agent_release.published_tags([{"tag_name": "agent-r101", "draft": "false"}])
    with pytest.raises(ValueError):
        agent_release.published_tags([{"tag_name": 101, "draft": False}])
    assert not agent_release.is_complete({"tag_name": "agent-r101", "draft": "false", "assets": []})
    assert not agent_release.is_complete(
        {"tag_name": "agent-r101", "draft": False, "assets": [{"name": agent_release.ASSET_NAME}, "bad"]}
    )

    with pytest.raises(ValueError):
        agent_release._validate_server_url("http://example.com")
    with pytest.raises(ValueError):
        agent_release._validate_server_url("https://u" + ":" + "p" + "@example.com")
    with pytest.raises(ValueError):
        agent_release._validate_server_url("https://example.com/sub")
    assert agent_release._validate_server_url("https://example.org/") == "https://example.org"

    for bad_code in ["-1", "0", "+1", "01", "1_000", "\u0661", "99999999999"]:
        with pytest.raises(argparse.ArgumentTypeError):
            agent_release._parse_code_arg(bad_code)
    assert agent_release._parse_code_arg("101") == 101


def test_main_keyboard_interrupt_and_exit_handling(monkeypatch, capsys):
    def raise_interrupt(_args):
        raise KeyboardInterrupt()

    monkeypatch.setattr(agent_release, "cmd_version", raise_interrupt)
    assert agent_release.main(["version"]) == 130
    assert "interrupted" in capsys.readouterr().err

    monkeypatch.setenv("GITHUB_RUN_NUMBER", "1")
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)

    def ok_version(_args):
        print("code=101")

    monkeypatch.setattr(agent_release, "cmd_version", ok_version)
    assert agent_release.main(["version"]) == 0


def test_sanitizer_covers_urls_auth_pem_ansi_and_active_secrets():
    pw = _mk_val("pw", "99", "zz")
    tok1 = _mk_val("tok", "Alpha", "11")
    tok2 = _mk_val("tok", "Beta", "22")
    hdr_auth = _mk_val("Author", "ization")
    hdr_proxy = _mk_val("Proxy-", "Author", "ization")
    sch_b = _mk_val("Bea", "rer")
    sch_bs = _mk_val("Bas", "ic")
    sch_d = _mk_val("Dig", "est")
    pem_b = _mk_val("-" * 5, "BEGIN ", "PRIVATE KEY", "-" * 5)
    pem_e = _mk_val("-" * 5, "END ", "PRIVATE KEY", "-" * 5)
    frag_key = _mk_val("id", "_tok", "en")

    url_sample = _mk_val(
        "https://",
        "usr",
        ":",
        pw,
        "%40x",
        "@example.com/p;jsessionid=",
        tok1,
        "?next=https://",
        "u2",
        ":",
        pw,
        "@example.org/q#",
        frag_key,
        "=",
        tok2,
    )
    out = agent_release._sanitize_text(url_sample)
    assert pw not in out and tok1 not in out and tok2 not in out
    assert "example.com" in out

    pct_sample = _mk_val("err%3F", "acc", "%3D", tok1, "%26b%3D", tok2, "%23", frag_key, "%3D", tok1)
    pct_out = agent_release._sanitize_text(pct_sample)
    assert tok1 not in pct_out and tok2 not in pct_out

    bare_frag = _mk_val("#", frag_key, "=", tok1, "&extra_", tok2)
    bare_out = agent_release._sanitize_text(bare_frag)
    assert tok1 not in bare_out and tok2 not in bare_out

    assert agent_release._sanitize_text("PR #42 ok") == "PR #42 ok"
    assert agent_release._sanitize_text("#opaque_" + tok1).startswith("#[REDACTED]")

    auth_samples = [
        _mk_val(hdr_auth, ": ", tok1),
        _mk_val(hdr_auth, ": ", sch_b, " ", tok1),
        _mk_val(hdr_proxy, ": ", sch_bs, " ", tok1),
        _mk_val(hdr_auth, ': "', "Custom ", tok1, '"'),
        _mk_val(hdr_auth, ": '", tok1, " ", tok2, "'"),
        _mk_val(hdr_auth, ": CustomScheme ", tok1),
        _mk_val(hdr_auth, ": Custom=", tok1, ", Second=", tok2),
        _mk_val(hdr_auth, ": ", sch_d, ' username="u", realm="r", qop="auth,auth-int", response="', tok1, '"'),
        _mk_val(sch_b, " ", tok1),
        _mk_val(sch_d, ' username="u", response="', tok1, '"'),
    ]
    for sample in auth_samples:
        cleaned = agent_release._sanitize_text(sample)
        assert tok1 not in cleaned and tok2 not in cleaned

    paired_pem = _mk_val("before ", pem_b, " MIIE", tok1, " ", pem_e, " after")
    cleaned_pem = agent_release._sanitize_text(paired_pem)
    assert tok1 not in cleaned_pem and "before " in cleaned_pem and " after" in cleaned_pem

    truncated_pem = _mk_val("pre ", "-" * 5, "BEGIN ", "X" * 128, tok1)
    assert tok1 not in agent_release._sanitize_text(truncated_pem)

    ansi_split = _mk_val("\x1b[1;31merr ", "s", "\x1b[0m", "ecret", "\x1b[1;31\x1b[0m", "\x1b]0;title\x07\x9b32mok")
    cleaned_ansi = agent_release._sanitize_text(ansi_split, secrets=("secret",))
    assert "secret" not in cleaned_ansi
    assert "[REDACTED]" in cleaned_ansi
    assert "ok" in cleaned_ansi
    assert agent_release._sanitize_text("\x1b[1;31\nabc") == " abc"


def test_sanitizer_slash_authority_pct_unquote_and_idempotency():
    ex1 = _mk_val("EX", "ID1")
    ex2 = _mk_val("EX", "ID2")
    fk = _mk_val("id", "_tok", "en")
    ak = _mk_val("access", "_tok", "en")
    sch_b = _mk_val("Bea", "rer")
    sch_d = _mk_val("Dig", "est")
    hdr_auth = _mk_val("Author", "ization")

    authority_probes = [
        (_mk_val("https://", "s/w", "@example.test/p"), "s/w"),
        (_mk_val("https://", "u@s/w", "@example.test/p"), "s/w"),
        (_mk_val("https://", "u:s/w", "@example.test/p"), "s/w"),
        (_mk_val("https://", "s.com/w", "@example.test/p"), "s.com/w"),
        (_mk_val("https://", "u@s.com/w", "@example.test/p"), "s.com/w"),
        (_mk_val("https://", "alice/", "SEC1", "@example.test/p"), "SEC1"),
        (_mk_val("https://", "usr:/", "@example.test/p"), "usr"),
        (_mk_val("https://", "usr://", "@example.test/p"), "usr"),
        (_mk_val("https://", "usr:pw/", "@example.test/p"), "pw"),
        (_mk_val("https://", "alice%2f", "SEC1", "%40example.test/p"), "SEC1"),
        (_mk_val("https%3a%2f%2f", "usr%3a%2f%2f", "%40example.test/p"), "usr"),
        (_mk_val("https://example.test/a://", "usr:/", "@example.org/p"), "usr"),
    ]
    for sample, secret in authority_probes:
        cleaned = agent_release._sanitize_text(sample)
        assert secret not in cleaned, (sample, cleaned)
        assert agent_release._sanitize_text(cleaned) == cleaned

    assert agent_release._sanitize_text("https://example.test/@alice/post") == "https://example.test/@alice/post"
    assert (
        agent_release._sanitize_text("https://example.test:8443/@alice/post") == "https://example.test:8443/@alice/post"
    )
    assert (
        agent_release._sanitize_text(_mk_val("https://u:", ex1, "@example.test:8443/@alice/post"))
        == "https://[REDACTED]@example.test:8443/@alice/post"
    )

    pct_probes = [
        _mk_val("%2523", fk, "%253D", ex1),
        _mk_val("err%2523", fk, "%253D", ex1),
        _mk_val("err %2523", fk, "%253D", ex1),
        _mk_val("%252523", fk, "%25253D", ex1),
        _mk_val("%25252523", fk, "%2525253D", ex1),
        _mk_val("err%253Fnext%253Dhttps%253A%252F%252Fu%253A", ex1, "%2540example.test"),
        _mk_val("https://example.test/p?next=https%253A%252F%252Fu%253A", ex1, "%2540example.test"),
        _mk_val("https://example.test/p?access%255Ftoken=", ex1),
        _mk_val("err%253Faccess%255Ftoken%253D", ex1),
        _mk_val("err%25253Faccess%25255Ftoken%25253D", ex1),
        _mk_val("https://example.test/p#", fk, "=", ex1, "&", ak, "=", ex2),
        _mk_val("https://example.test/p%2523", fk, "%253D", ex1),
        _mk_val("err%2523opaque_", ex1),
    ]
    for sample in pct_probes:
        cleaned = agent_release._sanitize_text(sample)
        assert ex1 not in cleaned and ex2 not in cleaned, (sample, cleaned)
        assert agent_release._sanitize_text(cleaned) == cleaned

    assert agent_release._sanitize_text("50%25 ok") == "50%25 ok"
    assert agent_release._sanitize_text("https://example.test/p#section-2") == "https://example.test/p#[REDACTED]"
    assert (
        agent_release._sanitize_text("https://example.test/p%2520q#section-2")
        == "https://example.test/p%2520q#[REDACTED]"
    )

    idempotent_exact = [
        ("https://example.test/p#section-2", "https://example.test/p#[REDACTED]"),
        ("[https://example.test/p#section-2]", "[https://example.test/p#[REDACTED]]"),
        ("[https://example.test/p?k=v]", "[https://example.test/p?k=[REDACTED]]"),
        (_mk_val("[", sch_b, " ", ex1, "]"), _mk_val("[", sch_b, " [REDACTED]]")),
        (_mk_val(hdr_auth, ": ", ex1), _mk_val(hdr_auth, ": [REDACTED]")),
        (_mk_val(hdr_auth, ": ", sch_b, " ", ex1, "; next=1"), _mk_val(hdr_auth, ": [REDACTED]; next=1")),
        (
            _mk_val(hdr_auth, ": ", sch_d, ' username="u", response="', ex1, '"'),
            _mk_val(hdr_auth, ": [REDACTED]"),
        ),
        ("https://example.test/p?k=[REDACTED]extra", "https://example.test/p?k=[REDACTED]"),
        ("https://example.test/p#[REDACTED]extra", "https://example.test/p#[REDACTED]"),
        (_mk_val(sch_b, " [REDACTED]", ex1), _mk_val(sch_b, " [REDACTED]")),
        ("https://example.test/p?k=[REDACTED-PEM]", "https://example.test/p?k=[REDACTED-PEM]"),
        ("https://example.test/p#[REDACTED-PEM]", "https://example.test/p#[REDACTED-PEM]"),
    ]
    for sample, expected in idempotent_exact:
        once = agent_release._sanitize_text(sample)
        assert once == expected, (sample, once, expected)
        assert agent_release._sanitize_text(once) == once


def test_sanitizer_and_json_50k_adversarial_benchmarks():
    vectors = [
        "\x1b[1;31" * 10000,
        "\x1b[" + "1;" * 25000,
        "\x1b]0;" + "a" * 50000,
        "a://" * 12500,
        "a://x/" * 8333,
        "a://x/@" * 7142,
        "a://x@y/" * 6250,
        "a://x:y/" * 6250,
        "a://" + "b/" * 25000,
        "a://" + "b/" * 24999 + "@h",
        "?k=v&" * 10000,
        ";m=v" * 12500,
        "#" + "x" * 50000,
        " #" * 25000,
        _mk_val("Author", "ization: ", "A" * 50000),
        _mk_val("-" * 5, "BEGIN ", "K" * 50000),
        "%25" * 16666,
        "%2523" * 10000,
    ]
    for vec in vectors:
        t0 = time.perf_counter()
        out = agent_release._sanitize_text(vec)
        assert time.perf_counter() - t0 < 0.1
        assert agent_release._sanitize_text(out) == out

    t0 = time.perf_counter()
    with pytest.raises(ValueError, match="depth"):
        agent_release._load_json_strict("[" * 50000 + "]" * 50000)
    assert time.perf_counter() - t0 < 0.1
