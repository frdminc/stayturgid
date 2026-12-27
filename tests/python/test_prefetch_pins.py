"""prefetch_pins fills the caches a deploy already checks, under the same locks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
APK_DEFAULTS = REPO / "ansible_collections/stayturgid/android_common/roles/bootstrap_apks/defaults/main.yml"
OTEL_DEFAULTS = REPO / "ansible_collections/stayturgid/termux/roles/termux_userland/defaults/main.yml"
MODULE = REPO / "ansible_collections/stayturgid/android_common/plugins/modules/android_apk.py"

_spec = importlib.util.spec_from_file_location("prefetch_pins", REPO / "control/bin/prefetch_pins.py")
assert _spec is not None and _spec.loader is not None
prefetch = importlib.util.module_from_spec(_spec)
sys.modules["prefetch_pins"] = prefetch
_spec.loader.exec_module(prefetch)

_apk_spec = importlib.util.spec_from_file_location("android_apk", MODULE)
assert _apk_spec is not None and _apk_spec.loader is not None
android_apk = importlib.util.module_from_spec(_apk_spec)
_apk_spec.loader.exec_module(android_apk)

PINNED_IDS = {"com.tailscale.ipn"}
# gh_latest entries: nothing to prefetch, the deploy resolves the newest release itself.
ROLLING_IDS = {
    "org.stayturgid.agent",
    "com.termux",
    "com.termux.boot",
    "com.termux.api",
    "com.termux.tasker",
    "com.termux.x11",
    "moe.shizuku.privileged.api",
}


def test_real_pins_are_the_fleet_set() -> None:
    pins, skipped = prefetch.load_apk_pins(APK_DEFAULTS.read_text())
    # Everything but Tailscale follows its newest upstream release (operator, 2026-11-21).
    assert set(skipped) == ROLLING_IDS
    assert {pin.ident for pin in pins} == PINNED_IDS
    assert all(len(pin.sha256) == 64 for pin in pins)


def test_otel_arch_and_cache_root_match_the_role() -> None:
    defaults = OTEL_DEFAULTS.read_text()
    assert prefetch.load_otel_arch(defaults) == "linux_arm64"
    # The deploy caches under stayturgid_otelcol_cache_root; prefetch must fill the same tree.
    assert (
        "stayturgid_otelcol_cache_root: \"{{ lookup('env', 'HOME') }}/.cache/stayturgid/otelcol-contrib\"" in defaults
    )
    assert prefetch.otel_cache_root() == Path.home() / ".cache/stayturgid/otelcol-contrib"
    assert "stayturgid_otelcol_version" not in defaults, "otelcol tracks the latest release; nothing is pinned"
    assert "sha256" not in defaults


def test_otel_loader_refuses_defaults_without_the_arch() -> None:
    with pytest.raises(prefetch.PrefetchError, match="no longer set stayturgid_otelcol_archive_arch"):
        prefetch.load_otel_arch("stayturgid_otelcol_enabled: true\n")


class _FakeCache:
    class ArtifactError(RuntimeError):
        pass

    def __init__(self, lookup_error: str = "") -> None:
        self.calls: list[dict] = []
        self.lookup_error = lookup_error

    def resolve_latest_version(self) -> str:
        if self.lookup_error:
            raise self.ArtifactError(self.lookup_error)
        return "0.170.1"

    def cache_latest(self, **kwargs) -> dict:
        self.calls.append(kwargs)
        return {}


def test_ensure_otel_caches_the_latest_release_where_the_deploy_looks(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeCache()
    monkeypatch.setattr(prefetch, "_cache_otelcol", lambda: fake)
    target = prefetch.latest_otel("linux_arm64")
    assert target == prefetch.OtelTarget("0.170.1", "linux_arm64")
    assert target.archive_name == "otelcol-contrib_0.170.1_linux_arm64.tar.gz"
    assert prefetch.ensure_otel(target, 30) in {"hit", "fetched"}
    assert fake.calls == [
        {
            "cache_root": prefetch.otel_cache_root(),
            "architecture": "linux_arm64",
            "timeout_seconds": 30,
            "version": "0.170.1",
        }
    ]


def test_a_failed_latest_lookup_is_a_prefetch_error(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeCache(lookup_error="rate limited")
    monkeypatch.setattr(prefetch, "_cache_otelcol", lambda: fake)
    with pytest.raises(prefetch.PrefetchError, match="rate limited"):
        prefetch.latest_otel("linux_arm64")


def test_partial_token_matches_the_deploy_downloader() -> None:
    source = MODULE.read_text()
    assert '("%s\\0%s\\0%s" % (repo, tag or "", pattern or ""))' in source
    assert prefetch.partial_token("a/b", "tag", "*.apk") == hashlib.sha256(b"a/b\0tag\0*.apk").hexdigest()[:16]


def test_lock_path_matches_cached_download() -> None:
    sha = "ab" * 32
    cached = os.path.join(android_apk.APK_CACHE_DIR, sha + ".apk")
    assert prefetch.apk_lock_path(prefetch.default_apk_cache(), sha) == Path(cached + ".lock")
    assert str(prefetch.default_apk_cache()) == android_apk.APK_CACHE_DIR


def test_ensure_apk_is_a_hit_without_downloading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b"hello-apk"
    digest = hashlib.sha256(payload).hexdigest()
    pin = prefetch.ApkPin("demo", "o/r", "v1", "demo.apk", digest)
    cached = prefetch.apk_cache_file(tmp_path, digest)
    cached.write_bytes(payload)
    monkeypatch.setattr(prefetch, "_gh_asset", lambda *_a, **_k: pytest.fail("resolved a hit"))
    monkeypatch.setattr(prefetch.asset_fetch, "fetch", lambda *_a, **_k: pytest.fail("fetched a hit"))
    assert prefetch.ensure_apk(pin, tmp_path, 30) == "hit"


def test_ensure_apk_fetches_into_the_deploy_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b"fresh-apk"
    digest = hashlib.sha256(payload).hexdigest()
    pin = prefetch.ApkPin("demo", "o/r", "v1", "demo.apk", digest)
    calls: list[Path] = []

    def fetch(_url: str, dest: Path, _timeout: int) -> None:
        calls.append(dest)
        dest.write_bytes(payload)

    monkeypatch.setattr(prefetch, "_gh_asset", lambda *_a, **_k: ("demo.apk", "https://example.invalid/demo.apk"))
    monkeypatch.setattr(prefetch.asset_fetch, "fetch", fetch)
    assert prefetch.ensure_apk(pin, tmp_path, 30) == "fetched"
    assert calls == [prefetch.apk_partial_dest(tmp_path, pin, "demo.apk")]
    assert prefetch.apk_cache_file(tmp_path, digest).read_bytes() == payload
    assert prefetch.ensure_apk(pin, tmp_path, 30) == "hit"
    assert len(calls) == 1


def test_wrong_sha_is_deleted_and_not_cached(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    digest = "cd" * 32
    pin = prefetch.ApkPin("demo", "o/r", "v1", "demo.apk", digest)

    def fetch(_url: str, dest: Path, _timeout: int) -> None:
        dest.write_bytes(b"nope")

    monkeypatch.setattr(prefetch, "_gh_asset", lambda *_a, **_k: ("demo.apk", "https://example.invalid/demo.apk"))
    monkeypatch.setattr(prefetch.asset_fetch, "fetch", fetch)
    with pytest.raises(prefetch.PrefetchError, match="wrong sha256"):
        prefetch.ensure_apk(pin, tmp_path, 30)
    dest = prefetch.apk_partial_dest(tmp_path, pin, "demo.apk")
    assert not dest.exists()
    assert not prefetch.apk_cache_file(tmp_path, digest).exists()


def test_a_failed_transfer_keeps_the_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    digest = "ef" * 32
    pin = prefetch.ApkPin("demo", "o/r", "v1", "demo.apk", digest)

    def fetch(_url: str, dest: Path, _timeout: int) -> None:
        dest.write_bytes(b"partial")
        raise prefetch.asset_fetch.FetchError("download of demo.apk failed. The partial file was kept.")

    monkeypatch.setattr(prefetch, "_gh_asset", lambda *_a, **_k: ("demo.apk", "https://example.invalid/demo.apk"))
    monkeypatch.setattr(prefetch.asset_fetch, "fetch", fetch)
    with pytest.raises(prefetch.PrefetchError, match="partial file was kept"):
        prefetch.ensure_apk(pin, tmp_path, 30)
    assert prefetch.apk_partial_dest(tmp_path, pin, "demo.apk").read_bytes() == b"partial"


def test_callers_share_one_script() -> None:
    plist = (REPO / "ansible/roles/control_node/templates/prefetch-pins.plist.j2").read_text()
    workflow = (REPO / ".github/workflows/prefetch-pins.yml").read_text()
    ensure = (REPO / "ansible/roles/control_node/tasks/agents_ensure.yml").read_text()
    agents = (REPO / "ansible/roles/control_node/tasks/agents.yml").read_text()
    assert "control/bin/prefetch_pins.py" in plist
    assert "control/bin/prefetch_pins.py" in workflow
    assert "com.stayturgid.prefetch-pins" in plist
    assert "com.stayturgid.prefetch-pins" in ensure
    assert "com.stayturgid.prefetch-pins" in agents
    assert "runs-on: self-hosted" not in workflow
    assert "cancel-in-progress: false" in workflow
    assert "Wake secrets are unset" in workflow


def test_dry_run_does_not_download_or_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    apk = tmp_path / "apk.yml"
    otel = tmp_path / "otel.yml"
    apk.write_text(
        "stayturgid_bootstrap_apks:\n"
        "  - id: demo\n"
        "    gh_repo: o/r\n"
        "    gh_tag: v1\n"
        "    gh_pattern: demo.apk\n"
        '    checksum: "sha256:' + ("ab" * 32) + '"\n'
    )
    otel.write_text("stayturgid_otelcol_archive_arch: linux_arm64\n")
    monkeypatch.setattr(prefetch, "_paths", lambda _repo: (apk, otel))
    monkeypatch.setattr(prefetch, "default_apk_cache", lambda: tmp_path / "apks")
    monkeypatch.setattr(prefetch, "update_checkout", lambda _repo: pytest.fail("updated"))
    monkeypatch.setattr(prefetch, "ensure_apk", lambda *_a, **_k: pytest.fail("downloaded"))
    monkeypatch.setattr(prefetch, "ensure_otel", lambda *_a, **_k: pytest.fail("downloaded"))
    monkeypatch.setattr(prefetch, "latest_otel", lambda arch: prefetch.OtelTarget("0.0.1", arch))
    assert prefetch.main(["--repo-root", str(tmp_path), "--dry-run", "--no-update"]) == 0


@pytest.mark.parametrize(
    "bad_home",
    [None, "", "   ", "relative/path", "/bad\npath", "/bad\x00path", "/bad space"],
)
def test_safe_home_rejects_invalid_values_without_pwd_fallback(
    monkeypatch: pytest.MonkeyPatch, bad_home: str | None
) -> None:
    env = {} if bad_home is None else {"HOME": bad_home}
    monkeypatch.setattr(prefetch.os, "environ", env)
    with pytest.raises(prefetch.PrefetchError, match="HOME"):
        prefetch.default_apk_cache()
    with pytest.raises(prefetch.PrefetchError, match="HOME"):
        prefetch.otel_cache_root()


@pytest.mark.parametrize("bad_segment", ["", ".", "..", "a/b", "a\\b", "1\x002", "1\n2", "1\x7f2"])
def test_otel_cache_dir_and_arch_reject_traversal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_segment: str
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(prefetch.PrefetchError, match="safe single path segment"):
        prefetch.otel_cache_dir(bad_segment)
    monkeypatch.setattr(prefetch, "_top_scalars", lambda _text: {prefetch._OTEL_ARCH_VAR: bad_segment})
    expected = "no longer set" if bad_segment == "" else "safe single path segment"
    with pytest.raises(prefetch.PrefetchError, match=expected):
        prefetch.load_otel_arch("ignored")


def test_sha256_file_and_apk_state_refuse_symlink_and_fifo(tmp_path: Path) -> None:
    target = tmp_path / "real.apk"
    payload = b"real-bytes"
    target.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    pin = prefetch.ApkPin("demo", "o/r", "v1", "demo.apk", digest)

    symlink = tmp_path / f"{digest}.apk"
    symlink.symlink_to(target)
    with pytest.raises(prefetch.PrefetchError):
        prefetch.sha256_file(symlink)
    assert prefetch.apk_state(pin, tmp_path) == "miss"

    symlink.unlink()
    os.mkfifo(symlink)
    with pytest.raises(prefetch.PrefetchError, match="regular file"):
        prefetch.sha256_file(symlink)
    assert prefetch.apk_state(pin, tmp_path) == "miss"

    with pytest.raises(prefetch.PrefetchError, match="NUL"):
        prefetch.sha256_file(Path("bad\x00name"))


def test_read_regular_text_refuses_oversized_invalid_utf8_and_symlink(tmp_path: Path) -> None:
    good = tmp_path / "good.yml"
    good.write_bytes(b"x" * 16)
    with pytest.raises(prefetch.PrefetchError, match="exceeds"):
        prefetch._read_regular_text(good, max_bytes=8)

    bad_utf8 = tmp_path / "bad.yml"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(prefetch.PrefetchError, match="UTF-8"):
        prefetch._read_regular_text(bad_utf8)

    link = tmp_path / "link.yml"
    link.symlink_to(good)
    with pytest.raises(prefetch.PrefetchError):
        prefetch._read_regular_text(link)


@pytest.mark.parametrize(
    ("repo", "tag", "pattern"),
    [
        ("-owner/repo", "v1", "*.apk"),
        ("owner/-repo", "v1", "*.apk"),
        ("owner/repo extra", "v1", "*.apk"),
        ("owner/repo", "-v1", "*.apk"),
        ("owner/repo", "v1\n", "*.apk"),
        ("owner/repo", "", "*.apk"),
        ("owner/repo", "v1", ""),
        ("owner/repo", "v1", "a\x00.apk"),
    ],
)
def test_gh_asset_rejects_bad_arguments(monkeypatch: pytest.MonkeyPatch, repo: str, tag: str, pattern: str) -> None:
    monkeypatch.setattr(prefetch.subprocess, "run", lambda *_a, **_k: pytest.fail("should not invoke gh"))
    with pytest.raises(prefetch.PrefetchError):
        prefetch._gh_asset(repo, tag, pattern)


@pytest.mark.parametrize(
    "payload",
    [
        '{"assets": [{"name": "a.apk", "url": "https://example.invalid/a.apk", "n": 1e999}]}',
        '{"assets": [], "assets": []}',
        '{"assets": [{"name": "a.apk", "url": "https://example.invalid/a.apk", "n": NaN}]}',
        '["not-a-dict"]',
        '{"assets": "not-a-list"}',
        '{"assets": [{"name": "a.apk", "url": "http://example.invalid/a.apk"}]}',
        '{"assets": [{"name": "../a.apk", "url": "https://example.invalid/a.apk"}]}',
    ],
)
def test_gh_asset_rejects_bad_json_and_urls(monkeypatch: pytest.MonkeyPatch, payload: str) -> None:
    proc = types.SimpleNamespace(returncode=0, stdout=payload, stderr="")
    monkeypatch.setattr(prefetch.subprocess, "run", lambda *_a, **_k: proc)
    with pytest.raises(prefetch.PrefetchError):
        prefetch._gh_asset("o/r", "v1", "*.apk")


def test_gh_asset_handles_recursion_non_int_rc_timeout_and_sanitizes(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_recursion(*_a, **_k):
        raise RecursionError("too deep")

    monkeypatch.setattr(json, "loads", raise_recursion)
    monkeypatch.setattr(
        prefetch.subprocess,
        "run",
        lambda *_a, **_k: types.SimpleNamespace(returncode=0, stdout="{}", stderr=""),
    )
    with pytest.raises(prefetch.PrefetchError, match="invalid JSON"):
        prefetch._gh_asset("o/r", "v1", "*.apk")

    monkeypatch.setattr(
        prefetch.subprocess,
        "run",
        lambda *_a, **_k: types.SimpleNamespace(
            returncode=False,
            stdout="",
            stderr="boom https://example.invalid/a?token=secret#frag\x1b[31m",
        ),
    )
    with pytest.raises(prefetch.PrefetchError) as exc_info:
        prefetch._gh_asset("o/r", "v1", "*.apk")
    message = str(exc_info.value)
    assert "token=secret" not in message
    assert "#frag" not in message
    assert "\x1b" not in message

    def raise_timeout(*_a, **_k):
        raise subprocess.TimeoutExpired(cmd="gh", timeout=60)

    monkeypatch.setattr(prefetch.subprocess, "run", raise_timeout)
    with pytest.raises(prefetch.PrefetchError, match="could not read o/r@v1"):
        prefetch._gh_asset("o/r", "v1", "*.apk")


def test_ensure_apk_lock_symlink_fifo_mode_cached_symlink_and_temp_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"lock-apk"
    digest = hashlib.sha256(payload).hexdigest()
    pin = prefetch.ApkPin("demo", "o/r", "v1", "demo.apk", digest)
    lock_path = prefetch.apk_lock_path(tmp_path, digest)
    target = tmp_path / "other"
    target.write_bytes(b"x")

    with pytest.raises(prefetch.PrefetchError, match="integer"):
        prefetch.ensure_apk(pin, tmp_path, True)
    with pytest.raises(prefetch.PrefetchError, match="between 1 and"):
        prefetch.ensure_apk(pin, tmp_path, prefetch.MAX_TIMEOUT_SECONDS + 1)

    lock_path.symlink_to(target)
    with pytest.raises(prefetch.PrefetchError, match="cannot open lock"):
        prefetch.ensure_apk(pin, tmp_path, 30)
    lock_path.unlink()

    os.mkfifo(lock_path)
    with pytest.raises(prefetch.PrefetchError, match="regular file"):
        prefetch.ensure_apk(pin, tmp_path, 30)
    lock_path.unlink()

    def fetch(_url: str, dest: Path, _timeout: int) -> None:
        dest.write_bytes(payload)

    monkeypatch.setattr(prefetch, "_gh_asset", lambda *_a, **_k: ("demo.apk", "https://example.invalid/demo.apk"))
    monkeypatch.setattr(prefetch.asset_fetch, "fetch", fetch)
    assert prefetch.ensure_apk(pin, tmp_path, 30) == "fetched"
    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600

    cached = prefetch.apk_cache_file(tmp_path, digest)
    cached.unlink()
    cached.symlink_to(target)
    with pytest.raises(prefetch.PrefetchError, match="regular file"):
        prefetch.ensure_apk(pin, tmp_path, 30)
    cached.unlink()

    def fail_replace(_src: str, _dst: Path) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(prefetch.os, "replace", fail_replace)
    with pytest.raises(prefetch.PrefetchError, match="cannot cache"):
        prefetch.ensure_apk(pin, tmp_path, 30)
    assert list(tmp_path.glob(f".{cached.name}.*.part")) == []


def test_update_checkout_guards_rev_parse_and_non_int_rc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "invalid repository path" in prefetch.update_checkout(Path("bad\x00repo"))

    def fake_timeout(cmd, **_k):
        assert _k["stdin"] is subprocess.DEVNULL
        assert _k["timeout"] == 60
        assert _k["encoding"] == "utf-8"
        assert _k["errors"] == "replace"
        if "rev-parse" in cmd:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)
        return types.SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(prefetch.subprocess, "run", fake_timeout)
    assert prefetch.update_checkout(tmp_path) == "checkout not updated (git fetch failed)"

    def fake_merge_fail_rev_timeout(cmd, **_k):
        if "fetch" in cmd:
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        if "merge" in cmd:
            return types.SimpleNamespace(returncode=1, stdout="", stderr="")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)

    monkeypatch.setattr(prefetch.subprocess, "run", fake_merge_fail_rev_timeout)
    assert prefetch.update_checkout(tmp_path) == "checkout left at unknown (origin/master is not a fast-forward)"

    def fake_bool_rc(cmd, **_k):
        if "fetch" in cmd:
            return types.SimpleNamespace(returncode=False, stdout="", stderr="")
        return types.SimpleNamespace(returncode=0, stdout="abc123\n", stderr="")

    monkeypatch.setattr(prefetch.subprocess, "run", fake_bool_rc)
    assert prefetch.update_checkout(tmp_path) == "checkout not updated (git fetch failed)"


def test_window_rejects_bool_cap_control_and_huge_env(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(prefetch.PrefetchError, match="integer"):
        prefetch._window(True)
    with pytest.raises(prefetch.PrefetchError, match="between 1 and"):
        prefetch._window(prefetch.MAX_TIMEOUT_SECONDS + 1)

    for bad in ("0", "-5", "86401", "30\n", "30\x00", "9" * 64, "1_000"):
        monkeypatch.setattr(prefetch.os, "environ", {"STAYTURGID_DOWNLOAD_TIMEOUT_SECONDS": bad})
        with pytest.raises(prefetch.PrefetchError):
            prefetch._window(None)


def test_main_rejects_symlink_defaults_bad_home_and_handles_keyboard_interrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_apk = tmp_path / "real_apk.yml"
    real_apk.write_text("stayturgid_bootstrap_apks: []\n")
    link_apk = tmp_path / "apk.yml"
    link_apk.symlink_to(real_apk)
    otel = tmp_path / "otel.yml"
    otel.write_text("stayturgid_otelcol_archive_arch: linux_arm64\n")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(prefetch, "_paths", lambda _repo: (link_apk, otel))
    assert prefetch.main(["--repo-root", str(tmp_path), "--dry-run", "--no-update"]) == 1
    assert capsys.readouterr().err.strip()

    monkeypatch.setenv("HOME", "relative/home")
    assert prefetch.main(["--repo-root", "~/repo", "--dry-run", "--no-update"]) == 1
    assert "HOME" in capsys.readouterr().err

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(prefetch, "_paths", lambda _repo: (real_apk, otel))

    def raise_interrupt(_arch: str):
        raise KeyboardInterrupt

    monkeypatch.setattr(prefetch, "latest_otel", raise_interrupt)
    assert prefetch.main(["--repo-root", str(tmp_path), "--dry-run", "--no-update"]) == 130
