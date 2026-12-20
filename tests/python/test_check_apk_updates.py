"""Unit tests for control/bin/check_apk_updates.py."""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
_MOD = REPO / "control" / "bin" / "check_apk_updates.py"
_spec = importlib.util.spec_from_file_location("check_apk_updates", _MOD)
assert _spec is not None
cau = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(cau)

# cau's own import of control.lib.hermes_notify (for its sys.path setup) has
# already run by this point, so this import needs no path manipulation here.
from control.lib import hermes_notify  # noqa: E402


class _RawResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> "_RawResponse":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _FakeResponse(_RawResponse):
    def __init__(self, payload: object) -> None:
        super().__init__(json.dumps(payload).encode())


# --- latest_tag_for -----------------------------------------------------------


def test_latest_tag_for_uses_releases_latest(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        return _FakeResponse({"tag_name": "v2.0.0"})

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_urlopen)
    assert cau.latest_tag_for("some/repo") == "v2.0.0"


def test_latest_tag_for_falls_back_to_tags_on_404(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    timeouts: list[float | None] = []

    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        calls.append(req.full_url)
        timeouts.append(timeout)
        assert timeout == cau.HTTP_TIMEOUT_SEC
        if "/releases/latest" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", None, None)  # type: ignore[arg-type]
        return _FakeResponse([{"name": "v3.1.0"}])

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_urlopen)
    assert cau.latest_tag_for("some/repo") == "v3.1.0"
    assert any("/tags" in c for c in calls)
    assert timeouts == [cau.HTTP_TIMEOUT_SEC, cau.HTTP_TIMEOUT_SEC]


def test_latest_tag_for_returns_none_on_non_404_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        raise urllib.error.HTTPError(req.full_url, 500, "Server Error", None, None)  # type: ignore[arg-type]

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_urlopen)
    assert cau.latest_tag_for("some/repo") is None


def test_latest_tag_for_returns_none_on_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        raise OSError("network unreachable")

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_urlopen)
    assert cau.latest_tag_for("some/repo") is None


@pytest.mark.parametrize(
    "bad_repo",
    ["../bad", "no-slash", "a/b?x=1", "", ". /x", "a/..", "./x", "a/.", "a/b\n", None, 123],
)
def test_latest_tag_for_rejects_invalid_repo_slug(monkeypatch: pytest.MonkeyPatch, bad_repo: object) -> None:
    def fail_urlopen(*args: object, **kwargs: object) -> None:
        pytest.fail("urlopen must not be called for invalid gh_repo")

    monkeypatch.setattr(cau.urllib.request, "urlopen", fail_urlopen)
    assert cau.latest_tag_for(bad_repo) is None


@pytest.mark.parametrize(
    "payload", [[], "str", None, 123, {}, {"tag_name": 123}, {"tag_name": ""}, {"tag_name": "   "}]
)
def test_latest_tag_for_rejects_invalid_release_payload(monkeypatch: pytest.MonkeyPatch, payload: object) -> None:
    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        return _FakeResponse(payload)

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_urlopen)
    assert cau.latest_tag_for("some/repo") is None


@pytest.mark.parametrize(
    "tags_payload",
    [{}, "str", None, [], [None], ["v1.0.0"], [{}], [{"name": 123}], [{"name": ""}], [{"name": "   "}]],
)
def test_latest_tag_for_rejects_invalid_tags_payload(monkeypatch: pytest.MonkeyPatch, tags_payload: object) -> None:
    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        if "/releases/latest" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", None, None)  # type: ignore[arg-type]
        return _FakeResponse(tags_payload)

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_urlopen)
    assert cau.latest_tag_for("some/repo") is None


def test_latest_tag_for_handles_non_utf8_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_invalid_json(req: urllib.request.Request, timeout: float | None = None) -> _RawResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        return _RawResponse(b"\xff\xfe")

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_invalid_json)
    assert cau.latest_tag_for("some/repo") is None

    def fake_replacement_char(req: urllib.request.Request, timeout: float | None = None) -> _RawResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        return _RawResponse(b'{"tag_name": "v1\xff"}')

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_replacement_char)
    assert cau.latest_tag_for("some/repo") == "v1\ufffd"


def test_latest_tag_for_handles_tags_non_utf8_and_recursion_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _RawResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        if "/releases/latest" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", None, None)  # type: ignore[arg-type]
        return _RawResponse(b"\xff\xfe")

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_urlopen)
    assert cau.latest_tag_for("some/repo") is None

    def raise_recursion(*args: object, **kwargs: object) -> object:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(cau.json, "loads", raise_recursion)
    assert cau.latest_tag_for("some/repo") is None


def test_latest_tag_for_handles_release_recursion_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _RawResponse:
        assert timeout == cau.HTTP_TIMEOUT_SEC
        return _RawResponse(b"{}")

    def raise_recursion(*args: object, **kwargs: object) -> object:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(cau.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(cau.json, "loads", raise_recursion)
    assert cau.latest_tag_for("some/repo") is None


# --- main() --------------------------------------------------------------------


def test_main_skips_own_release_and_notifies_on_mismatch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    state_path = tmp_path / "apk-updates.json"
    monkeypatch.setattr(cau, "STATE_PATH", str(state_path))

    checked = []

    def fake_latest_tag_for(gh_repo: str) -> str:
        checked.append(gh_repo)
        # djbclark/stayturgid backs org.stayturgid.agent, which must be
        # skipped — if it weren't, this deliberately-mismatched value would
        # show up as a false-positive "update" every run.
        if gh_repo == "djbclark/stayturgid":
            return "ops-v9.9.9"
        return "v999.999.999"

    monkeypatch.setattr(cau, "latest_tag_for", fake_latest_tag_for)
    monkeypatch.setattr(cau, "resolve_target", lambda route: "telegram:838808636:44130")

    sent: dict[str, list[str]] = {}
    monkeypatch.setattr(cau.subprocess, "run", lambda args, **kw: sent.setdefault("args", args))

    cau.main()

    assert "djbclark/stayturgid" not in checked
    assert state_path.exists()
    state = json.loads(state_path.read_text())
    assert state["updates"], "expected at least one mismatched pinned APK"
    assert "args" in sent
    assert sent["args"][:3] == ["hermes", "send", "-t"]
    assert sent["args"][3] == "telegram:838808636:44130"


def test_main_does_not_notify_when_everything_current(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    state_path = tmp_path / "apk-updates.json"
    monkeypatch.setattr(cau, "STATE_PATH", str(state_path))
    monkeypatch.setattr(cau, "latest_tag_for", lambda gh_repo: None)

    called = []
    monkeypatch.setattr(cau.subprocess, "run", lambda *a, **kw: called.append(a))

    cau.main()

    assert called == []
    state = json.loads(state_path.read_text())
    assert state["updates"] == []


# --- change detection (no re-nag for an unchanged pending set) -----------------


def _patch_notifier(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[list[str], Path]:
    """Point the checker at a tmp state file; record hermes_notify calls."""
    state_path = tmp_path / "apk-updates.json"
    monkeypatch.setattr(cau, "STATE_PATH", str(state_path))
    sent: list[str] = []
    monkeypatch.setattr(cau, "hermes_notify", lambda msg: sent.append(msg))
    return sent, state_path


def test_normalize_updates_sorts_and_dedups() -> None:
    assert cau.normalize_updates(["b: 1 -> 2", "a: 1 -> 2", "b: 1 -> 2"]) == ["a: 1 -> 2", "b: 1 -> 2"]


def test_load_last_updates_tolerates_missing_corrupt_and_unsorted(tmp_path: Path) -> None:
    assert cau.load_last_updates(str(tmp_path / "missing.json")) == []

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json")
    assert cau.load_last_updates(str(corrupt)) == []

    odd = tmp_path / "odd.json"
    odd.write_text(json.dumps({"updates": ["b: 1 -> 2", 3, "a: 1 -> 2", "b: 1 -> 2"]}))
    assert cau.load_last_updates(str(odd)) == ["a: 1 -> 2", "b: 1 -> 2"]


def test_main_sends_on_first_detection(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sent, state_path = _patch_notifier(monkeypatch, tmp_path)
    monkeypatch.setattr(cau, "latest_tag_for", lambda gh_repo: "v2.0.0")

    cau.main()

    assert len(sent) == 1
    assert "Stayturgid pinned APK updates available" in sent[0]
    assert "-> v2.0.0" in sent[0]
    state = json.loads(state_path.read_text())
    assert state["updates"]


def test_main_no_resend_when_pending_set_unchanged(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sent, state_path = _patch_notifier(monkeypatch, tmp_path)
    monkeypatch.setattr(cau, "latest_tag_for", lambda gh_repo: "v2.0.0")

    cau.main()
    assert len(sent) == 1

    cau.main()

    assert len(sent) == 1, "unchanged pending set must not re-notify"
    # The pending set is still printed to stdout for the Jobber log.
    out = capsys.readouterr().out
    assert "Stayturgid pinned APK updates available" in out
    assert "-> v2.0.0" in out
    state = json.loads(state_path.read_text())
    assert state["updates"]


def test_main_resends_when_latest_tag_changes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sent, _state_path = _patch_notifier(monkeypatch, tmp_path)
    latest = {"tag": "v2.0.0"}
    monkeypatch.setattr(cau, "latest_tag_for", lambda gh_repo: latest["tag"])

    cau.main()
    assert len(sent) == 1
    assert "-> v2.0.0" in sent[0]

    latest["tag"] = "v3.0.0"
    cau.main()

    assert len(sent) == 2
    assert "-> v3.0.0" in sent[1]
    assert "v2.0.0" not in sent[1]


def test_main_no_send_when_empty_on_first_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sent, state_path = _patch_notifier(monkeypatch, tmp_path)
    monkeypatch.setattr(cau, "latest_tag_for", lambda gh_repo: None)

    cau.main()

    assert sent == []
    state = json.loads(state_path.read_text())
    assert state["updates"] == []


def test_main_notifies_once_when_updates_clear_then_stays_quiet(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sent, state_path = _patch_notifier(monkeypatch, tmp_path)
    latest: dict[str, str | None] = {"tag": "v2.0.0"}
    monkeypatch.setattr(cau, "latest_tag_for", lambda gh_repo: latest["tag"])

    cau.main()
    assert len(sent) == 1 and "available" in sent[0]

    # Pins caught up / GitHub unreachable: nothing pending any more.
    latest["tag"] = None
    cau.main()

    assert len(sent) == 2
    assert "cleared" in sent[1]
    state = json.loads(state_path.read_text())
    assert state["updates"] == []

    cau.main()
    assert len(sent) == 2, "empty -> empty is not a change"


def test_main_corrupt_state_treated_as_first_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sent, state_path = _patch_notifier(monkeypatch, tmp_path)
    monkeypatch.setattr(cau, "latest_tag_for", lambda gh_repo: "v2.0.0")
    state_path.write_text("{not json")

    cau.main()

    assert len(sent) == 1
    state = json.loads(state_path.read_text())
    assert state["updates"]


# --- route resolution via the inbox register (control/lib/hermes_notify) -------


def test_hermes_route_resolves_from_register_fixture(tmp_path: Path) -> None:
    """A fixture site dir stands in for the real site-djbclark checkout, so this
    route resolves deterministically without the register having landed yet."""
    site_dir = tmp_path / "site-djbclark"
    registry_dir = site_dir / "registry"
    registry_dir.mkdir(parents=True)
    (registry_dir / "telegram-inbox.env").write_text("INBOX_ROUTE_STAYTURGID_APK_UPDATES=telegram:838808636:44130\n")

    target = cau.resolve_target(cau.HERMES_ROUTE, site_dir=site_dir)

    assert target == "telegram:838808636:44130"


def test_hermes_route_falls_back_when_register_missing(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """A site dir with no registry env file must not silence the ping."""
    site_dir = tmp_path / "site-djbclark-no-registry"
    site_dir.mkdir()

    with caplog.at_level(logging.WARNING, logger=hermes_notify.logger.name):
        target = cau.resolve_target(cau.HERMES_ROUTE, site_dir=site_dir)

    assert target == hermes_notify.FALLBACK_TARGET
    assert any("fallback" in record.message for record in caplog.records)


def test_hermes_route_falls_back_when_route_missing_from_register(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An env file that exists but has no entry for this route also falls back."""
    site_dir = tmp_path / "site-djbclark"
    registry_dir = site_dir / "registry"
    registry_dir.mkdir(parents=True)
    (registry_dir / "telegram-inbox.env").write_text("INBOX_ROUTE_SOME_OTHER_ROUTE=telegram:838808636:99999\n")

    with caplog.at_level(logging.WARNING, logger=hermes_notify.logger.name):
        target = cau.resolve_target(cau.HERMES_ROUTE, site_dir=site_dir)

    assert target == hermes_notify.FALLBACK_TARGET
    assert any("fallback" in record.message for record in caplog.records)


def test_hermes_notify_sends_to_resolved_target(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """check_apk_updates.hermes_notify() must use the route-resolved target, not a literal."""
    monkeypatch.setattr(cau, "resolve_target", lambda route: "telegram:838808636:44130")
    captured: dict[str, object] = {}

    def fake_run(args: list[str], **kw: object) -> None:
        captured["args"] = args
        captured["timeout"] = kw.get("timeout")

    monkeypatch.setattr(cau.subprocess, "run", fake_run)

    cau.hermes_notify("a message")

    assert captured["args"] == ["hermes", "send", "-t", "telegram:838808636:44130", "a message"]
    assert captured["timeout"] == cau.HERMES_TIMEOUT_SEC


@pytest.mark.parametrize(
    "exc",
    [
        FileNotFoundError("hermes not found"),
        subprocess.TimeoutExpired(["hermes", "send"], 30),
        ValueError("invalid argument"),
    ],
)
def test_hermes_notify_logs_warning_on_subprocess_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc: Exception,
) -> None:
    monkeypatch.setattr(cau, "resolve_target", lambda route: "telegram:838808636:44130")

    def fail_run(*args: object, **kwargs: object) -> None:
        raise exc

    monkeypatch.setattr(cau.subprocess, "run", fail_run)

    cau.hermes_notify("a message")

    err = capsys.readouterr().err
    assert "WARN:" in err


def test_hermes_notify_logs_warning_on_resolve_target_value_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail_resolve(route: str) -> str:
        raise ValueError("bad route")

    monkeypatch.setattr(cau, "resolve_target", fail_resolve)

    cau.hermes_notify("a message")

    err = capsys.readouterr().err
    assert "WARN:" in err


# --- load_last_updates & write_state ------------------------------------------


def test_load_last_updates_returns_empty_on_recursion_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    deep = tmp_path / "deep.json"
    deep.write_text("{}", encoding="utf-8")

    def raise_recursion(*args: object, **kwargs: object) -> object:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(cau.json, "load", raise_recursion)
    assert cau.load_last_updates(str(deep)) == []


def test_write_state_supports_bare_relative_filename(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)

    cau.write_state("apk-updates.json", ["owner/app: v1 -> v2"])

    state_file = tmp_path / "apk-updates.json"
    assert state_file.exists()
    data = json.loads(state_file.read_text(encoding="utf-8"))
    assert data["updates"] == ["owner/app: v1 -> v2"]
    assert [p.name for p in tmp_path.iterdir()] == ["apk-updates.json"]


def test_write_state_fdopen_failure_closes_fd_and_cleans_temp(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    real_mkstemp = tempfile.mkstemp
    real_close = os.close
    created: dict[str, object] = {}
    closed_fds: list[int] = []

    def spy_mkstemp(
        suffix: str | None = None,
        prefix: str | None = None,
        dir: str | os.PathLike[str] | None = None,
        text: bool = False,
    ) -> tuple[int, str]:
        fd, name = real_mkstemp(suffix=suffix, prefix=prefix, dir=dir, text=text)
        created["fd"] = fd
        created["tmp"] = name
        return fd, name

    def spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def fail_fdopen(*args: object, **kwargs: object) -> object:
        raise OSError("fdopen failed")

    monkeypatch.setattr(cau.tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(cau.os, "close", spy_close)
    monkeypatch.setattr(cau.os, "fdopen", fail_fdopen)

    target = tmp_path / "apk-updates.json"
    cau.write_state(str(target), ["owner/app: v1 -> v2"])

    assert closed_fds == [created["fd"]]
    assert isinstance(created["tmp"], str)
    assert created["tmp"] != f"{target}.tmp"
    assert not Path(created["tmp"]).exists()
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []
    assert "WARN:" in capsys.readouterr().err


def test_write_state_replace_failure_removes_temp(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    real_mkstemp = tempfile.mkstemp
    created: dict[str, str] = {}

    def spy_mkstemp(
        suffix: str | None = None,
        prefix: str | None = None,
        dir: str | os.PathLike[str] | None = None,
        text: bool = False,
    ) -> tuple[int, str]:
        fd, name = real_mkstemp(suffix=suffix, prefix=prefix, dir=dir, text=text)
        created["tmp"] = name
        return fd, name

    def fail_replace(src: str, dst: str) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(cau.tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(cau.os, "replace", fail_replace)

    target = tmp_path / "apk-updates.json"
    cau.write_state(str(target), ["owner/app: v1 -> v2"])

    assert created["tmp"] != f"{target}.tmp"
    assert not Path(created["tmp"]).exists()
    assert not Path(f"{target}.tmp").exists()
    assert list(tmp_path.iterdir()) == []
    assert "WARN:" in capsys.readouterr().err


# --- main() hardening guards --------------------------------------------------


def _write_defaults_yaml(root: Path, content: str) -> Path:
    yaml_path = root / "ansible_collections/stayturgid/android_common/roles/bootstrap_apks/defaults/main.yml"
    yaml_path.parent.mkdir(parents=True, exist_ok=True)
    yaml_path.write_text(content, encoding="utf-8")
    return yaml_path


@pytest.mark.parametrize(
    "content",
    [
        "",
        "- not-a-dict\n",
        "plain string\n",
        "stayturgid_bootstrap_apks: not-a-list\n",
        "stayturgid_bootstrap_apks: null\n",
        ":\n  - [\n",
    ],
)
def test_main_handles_invalid_yaml_shapes_safely(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    content: str,
) -> None:
    sent, state_path = _patch_notifier(monkeypatch, tmp_path)
    monkeypatch.setattr(cau, "_REPO_ROOT", str(tmp_path))
    _write_defaults_yaml(tmp_path, content)

    rc = cau.main()

    assert rc == 1
    assert sent == []
    assert not state_path.exists()
    assert "Error reading" in capsys.readouterr().err


def test_main_handles_missing_yaml_safely(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sent, state_path = _patch_notifier(monkeypatch, tmp_path)
    monkeypatch.setattr(cau, "_REPO_ROOT", str(tmp_path))

    rc = cau.main()

    assert rc == 1
    assert sent == []
    assert not state_path.exists()
    assert "Error reading" in capsys.readouterr().err


def test_main_skips_non_dict_apk_entries(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sent, state_path = _patch_notifier(monkeypatch, tmp_path)
    monkeypatch.setattr(cau, "_REPO_ROOT", str(tmp_path))
    _write_defaults_yaml(
        tmp_path,
        "\n".join(
            [
                "stayturgid_bootstrap_apks:",
                "  - not-a-dict",
                "  - null",
                "  - 42",
                "  - id: [unhashable]",
                "    gh_repo: owner/unhashable",
                "    gh_tag: v1.0.0",
                "  - gh_repo: 123",
                "    gh_tag: v1.0.0",
                "  - gh_repo: owner/good",
                "    gh_tag: v1.0.0",
            ]
        )
        + "\n",
    )
    checked: list[str] = []

    def fake_latest(gh_repo: str) -> str:
        checked.append(gh_repo)
        return "v2.0.0"

    monkeypatch.setattr(cau, "latest_tag_for", fake_latest)

    rc = cau.main()

    assert rc == 0
    assert checked == ["owner/unhashable", "owner/good"]
    assert len(sent) == 1
    assert "owner/good: v1.0.0 -> v2.0.0" in sent[0]
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert "owner/good: v1.0.0 -> v2.0.0" in state["updates"]


def test_main_returns_130_on_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_notifier(monkeypatch, tmp_path)

    def raise_interrupt(gh_repo: str) -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr(cau, "latest_tag_for", raise_interrupt)

    assert cau.main() == 130
