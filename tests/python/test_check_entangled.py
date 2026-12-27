"""Unit tests for hardened control.site_contract.check_entangled."""

from __future__ import annotations

import ast
import os
import sys
import types
from pathlib import Path, PosixPath
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from control.site_contract import check_entangled as ce


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _PathSub(PosixPath):
    pass


def _make_fake_entangled(
    monkeypatch: pytest.MonkeyPatch,
    *,
    targets: dict[str, Any],
    input_files: list[Any] | None = None,
    target_order: list[Any] | None = None,
    on_document_init: Any | None = None,
) -> None:
    """Install lightweight fake entangled.* modules without requiring entangled-cli."""
    cfg_mod = types.ModuleType("entangled.config")

    class _AnnotationMethod:
        NAKED = "naked"

    setattr(cfg_mod, "AnnotationMethod", _AnnotationMethod)

    io_mod = types.ModuleType("entangled.io")

    class _TransactionMode:
        SHOW = "show"

    class _Txn:
        def __init__(self, fs: Any) -> None:
            self.fs = fs

    class _TxnCtx:
        def __init__(self, mode: Any, fs: Any = None) -> None:
            self.mode = mode
            self.fs = fs

        def __enter__(self) -> _Txn:
            return _Txn(self.fs)

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            return None

    setattr(io_mod, "TransactionMode", _TransactionMode)
    setattr(io_mod, "transaction", _TxnCtx)

    virt_mod = types.ModuleType("entangled.io.virtual")

    class _FileCache:
        pass

    class _VirtualFS:
        def __init__(self, data: dict[str, str] | None = None) -> None:
            self.data = data or {}

        @classmethod
        def from_dict(cls, mapping: dict[str, str]) -> _VirtualFS:
            return cls(dict(mapping))

    setattr(virt_mod, "FileCache", _FileCache)
    setattr(virt_mod, "VirtualFS", _VirtualFS)

    iface_mod = types.ModuleType("entangled.interface")

    class _RefMap:
        def targets(self) -> list[Any]:
            if target_order is not None:
                return list(target_order)
            return [Path(k) for k in targets]

    class _Document:
        def __init__(self) -> None:
            if on_document_init is not None:
                on_document_init()
            self.reference_map = _RefMap()

        def input_files(self) -> list[Any]:
            if input_files is None:
                return [Path("SITE-CONTRACT.md")]
            return list(input_files)

        def load(self, txn: Any) -> None:
            self._loaded = txn.fs

        def target_text(self, path: Any) -> tuple[Any, set[Any]]:
            return targets[path.as_posix()], set()

    setattr(iface_mod, "Document", _Document)

    pkg_mod = types.ModuleType("entangled")
    monkeypatch.setitem(sys.modules, "entangled", pkg_mod)
    monkeypatch.setitem(sys.modules, "entangled.config", cfg_mod)
    monkeypatch.setitem(sys.modules, "entangled.io", io_mod)
    monkeypatch.setitem(sys.modules, "entangled.io.virtual", virt_mod)
    monkeypatch.setitem(sys.modules, "entangled.interface", iface_mod)


def _create_repo_skeleton(
    tmp_path: Path,
    *,
    templates: dict[str, bytes] | None = None,
    contract_bytes: bytes = b"# contract\n",
    config_bytes: bytes = b'version = "2.0"\n',
) -> Path:
    root = tmp_path / "repo"
    tpl_dir = root / "control" / "site_contract" / "templates"
    (tpl_dir / "registry").mkdir(parents=True)
    (root / "SITE-CONTRACT.md").write_bytes(contract_bytes)
    (root / "entangled.toml").write_bytes(config_bytes)
    default_templates = {
        ".gitignore": b"*.log\n",
        "registry/ports.yml": b"ports: {}\n",
        "registry/paths.yml": b"paths: {}\n",
    }
    for rel, content in (templates if templates is not None else default_templates).items():
        dst = tpl_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)
    return root


def test_sanitize_diagnostic_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert ce._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert ce.REDACTED == diag_redact.REDACTED

    calls: list[tuple[object, int | None, bool]] = []

    def _fake_shared(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(ce, "_shared_sanitize_diagnostic", _fake_shared)
    assert ce.sanitize_diagnostic("hello") == "delegated"
    assert calls == [("hello", None, True)]

    with pytest.raises(ce.EntangledCheckError):
        ce.sanitize_diagnostic(_StrSub("hello"))
    bad_diag: Any = True
    with pytest.raises(ce.EntangledCheckError):
        ce.sanitize_diagnostic(bad_diag)


def test_sanitize_diagnostic_integration_redaction_and_idempotency() -> None:
    placeholder = _join("aaaa", "1111")
    placeholder2 = _join("bbbb", "2222")
    probes = [
        ("url_userinfo", _join("https://", "alice:", placeholder, "@host.example/p"), placeholder),
        ("auth_bearer", _join("Author", "ization: ", "Bea", "rer ", placeholder), placeholder),
        ("kv_token", _join("tok", "en=", placeholder), placeholder),
        ("kv_json", _join('{"api_', 'key": "', placeholder, '", "ok": true}'), placeholder),
        ("cli_short_u", _join("cu", "rl ", "-", "u ", "alice:", placeholder2, " https://host.example"), placeholder2),
        (
            "cli_long_user",
            _join("cu", "rl ", "--", "us", "er ", "alice:", placeholder2, " https://host.example"),
            placeholder2,
        ),
        ("ansi_bidi", _join("err\r\n", "Bea", "rer ", placeholder, "\x1b[31m\u202e"), placeholder),
    ]
    for name, raw, secret in probes:
        once = ce.sanitize_diagnostic(raw)
        assert secret not in once, f"leaked {secret!r} for {name}: {once!r}"
        assert ce.REDACTED in once, f"missing marker for {name}: {once!r}"
        assert "\n" not in once and "\r" not in once and "\x1b" not in once and "\u202e" not in once
        assert ce.sanitize_diagnostic(once) == once, f"non-idempotent for {name}: {once!r}"

    for benign in (
        "control/site_contract/templates/.gitignore",
        "drift: .gitignore (SITE-CONTRACT.md vs templates/)",
        "site-contract Entangled parity OK (9 literate templates; 2 registry seeds generator-owned)",
        "https://example.com/docs/path?page=2&lang=en",
        "user@example.com",
        "annotation=naked mode=docs count=42 status=ok",
    ):
        assert ce.sanitize_diagnostic(benign) == benign


def test_exact_type_and_env_validation() -> None:
    with pytest.raises(ce.EntangledCheckError):
        ce.sanitize_diagnostic(_StrSub("hello"))
    bad_diag: Any = True
    with pytest.raises(ce.EntangledCheckError):
        ce.sanitize_diagnostic(bad_diag)
    assert ce._validate_env_path({}) is None
    assert ce._validate_env_path({"HOME": "/tmp/example"}) == Path("/tmp/example")

    bad_homes: list[Any] = [
        "",
        "relative/path",
        "/tmp/../etc",
        " /tmp/padded",
        "/tmp/a\x00b",
        "/tmp/a\x85b",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/tmp/a\u202eb",
        "/tmp/a\u200bb",
        "/tmp/a\ud800b",
        _StrSub("/tmp/sub"),
        True,
        123,
    ]
    for bad in bad_homes:
        with pytest.raises(ce.EntangledCheckError):
            ce._validate_env_path({"HOME": bad})

    for bad_path in (True, 1, "/tmp/str", _PathSub("/tmp/sub"), Path("/tmp/a\u2028b"), Path("/tmp/a\x85b")):
        with pytest.raises(ce.EntangledCheckError):
            ce._validate_fs_path(bad_path, label="repo_root")

    bad_argvs: list[Any] = ["--help", ("--help",), [True], [1], [_StrSub("x")], ["\u2029"]]
    for bad_argv in bad_argvs:
        with pytest.raises(ce.EntangledCheckError):
            ce._validate_argv(bad_argv)


def test_validate_relative_posix_and_to_template_relative() -> None:
    assert ce._to_template_relative(Path("control/site_contract/templates/.gitignore")) == ".gitignore"
    assert ce._to_template_relative(Path("templates/a/b.yml")) == "a/b.yml"
    for bad in (
        "/abs/path",
        "control/site_contract/templates/../evil",
        "control/site_contract/templates/a\\b",
        "control/site_contract/templates/a\u2028b",
        "control/site_contract/templates/a\x85b",
        "control/site_contract/templates/a\u2029b",
        "C:/win/path",
        "other/place/file.txt",
    ):
        with pytest.raises(ce.EntangledCheckError):
            ce._to_template_relative(Path(bad))
    for bad_rel in (
        "",
        "/abs/path",
        "dir/",
        "../evil",
        "./a",
        "a//b",
        "a\\b",
        "C:/win/path",
        "a\u2028b",
        "a\x85b",
        "a\u2029b",
    ):
        with pytest.raises(ce.EntangledCheckError):
            ce._validate_relative_posix(bad_rel, label="rel")


def test_hardened_io_rejects_symlinks_fifos_bounds_and_bad_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Symlink SITE-CONTRACT.md
    root = _create_repo_skeleton(tmp_path / "sym_contract")
    outside = tmp_path / "outside.md"
    outside.write_text("# outside\n", encoding="utf-8")
    (root / "SITE-CONTRACT.md").unlink()
    (root / "SITE-CONTRACT.md").symlink_to(outside)
    problems = ce.check_parity(repo_root=root)
    assert len(problems) == 1 and "symlink" in problems[0].lower()

    # Symlink entangled.toml
    root2 = _create_repo_skeleton(tmp_path / "sym_cfg")
    (root2 / "entangled.toml").unlink()
    (root2 / "entangled.toml").symlink_to(outside)
    problems2 = ce.check_parity(repo_root=root2)
    assert len(problems2) == 1 and "symlink" in problems2[0].lower()

    # FIFO SITE-CONTRACT.md (O_NONBLOCK must not hang)
    if hasattr(os, "mkfifo"):
        root3 = _create_repo_skeleton(tmp_path / "fifo_contract")
        (root3 / "SITE-CONTRACT.md").unlink()
        os.mkfifo(root3 / "SITE-CONTRACT.md")
        problems3 = ce.check_parity(repo_root=root3)
        assert len(problems3) == 1 and "non-regular" in problems3[0].lower()

    # Size cap on SITE-CONTRACT.md and template file
    root4 = _create_repo_skeleton(tmp_path / "oversized", contract_bytes=b"x" * 64)
    monkeypatch.setattr(ce, "MAX_CONTRACT_BYTES", 16)
    problems4 = ce.check_parity(repo_root=root4)
    assert len(problems4) == 1 and "exceeds" in problems4[0].lower()

    monkeypatch.setattr(ce, "MAX_CONTRACT_BYTES", 1024)
    _make_fake_entangled(monkeypatch, targets={"control/site_contract/templates/.gitignore": "*.log\n"})
    root5 = _create_repo_skeleton(tmp_path / "tpl_symlink")
    (root5 / "control" / "site_contract" / "templates" / "extra.link").symlink_to(outside)
    problems5 = ce.check_parity(repo_root=root5)
    assert any("symlink" in p.lower() for p in problems5)

    # FIFO inside templates/
    if hasattr(os, "mkfifo"):
        root6 = _create_repo_skeleton(tmp_path / "tpl_fifo")
        os.mkfifo(root6 / "control" / "site_contract" / "templates" / "pipe")
        problems6 = ce.check_parity(repo_root=root6)
        assert any("non-regular" in p.lower() for p in problems6)

    # Invalid UTF-8 template and NUL byte in SITE-CONTRACT.md
    root7 = _create_repo_skeleton(
        tmp_path / "bad_utf8",
        templates={".gitignore": b"\xff\xfe", "registry/ports.yml": b"p\n", "registry/paths.yml": b"q\n"},
    )
    problems7 = ce.check_parity(repo_root=root7)
    assert any("utf-8" in p.lower() for p in problems7)

    root8 = _create_repo_skeleton(tmp_path / "nul_contract", contract_bytes=b"abc\x00def")
    problems8 = ce.check_parity(repo_root=root8)
    assert any("nul" in p.lower() for p in problems8)

    # max_bytes rejects bool trap
    root_fd = os.open(root8, os.O_RDONLY)
    try:
        with pytest.raises(ce.EntangledCheckError):
            ce._read_regular_file_at(root_fd, "entangled.toml", max_bytes=True, label="cfg")
        with pytest.raises(ce.EntangledCheckError):
            ce._read_regular_file_at(root_fd, "entangled.toml", max_bytes=0, label="cfg")
    finally:
        os.close(root_fd)

    # Depth cap and file count cap
    monkeypatch.setattr(ce, "MAX_DIR_DEPTH", 1)
    root9 = _create_repo_skeleton(
        tmp_path / "deep",
        templates={
            ".gitignore": b"*.log\n",
            "a/b/c.txt": b"deep\n",
            "registry/ports.yml": b"p\n",
            "registry/paths.yml": b"q\n",
        },
    )
    problems9 = ce.check_parity(repo_root=root9)
    assert any("max depth" in p.lower() for p in problems9)

    monkeypatch.setattr(ce, "MAX_DIR_DEPTH", 16)
    monkeypatch.setattr(ce, "MAX_TEMPLATE_FILES", 2)
    problems10 = ce.check_parity(repo_root=_create_repo_skeleton(tmp_path / "many"))
    assert any("max file count" in p.lower() for p in problems10)


def test_check_parity_and_main_with_fake_entangled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = _create_repo_skeleton(tmp_path)
    _make_fake_entangled(monkeypatch, targets={"control/site_contract/templates/.gitignore": "*.log"})
    monkeypatch.setattr(ce, "REPO_ROOT", root)
    before_cwd = os.getcwd()

    assert ce.check_parity(repo_root=root) == []
    assert ce.main([]) == 0
    assert os.getcwd() == before_cwd
    out = capsys.readouterr().out
    assert "parity OK (1 literate templates; 2 registry seeds generator-owned)" in out

    # Drift, unexpected file, missing seed, dual-owned seed
    (root / "control" / "site_contract" / "templates" / ".gitignore").write_bytes(b"*.tmp\n")
    (root / "control" / "site_contract" / "templates" / "extra.txt").write_bytes(b"x\n")
    (root / "control" / "site_contract" / "templates" / "registry" / "paths.yml").unlink()
    _make_fake_entangled(
        monkeypatch,
        targets={
            "control/site_contract/templates/.gitignore": "*.log\n",
            "control/site_contract/templates/registry/ports.yml": "ports: {}\n",
        },
    )
    problems = ce.check_parity(repo_root=root)
    assert any("drift: .gitignore" in p for p in problems)
    assert any("unexpected non-literate template" in p and "extra.txt" in p for p in problems)
    assert any("missing generator-owned registry seed: registry/paths.yml" in p for p in problems)
    assert any("must not be an Entangled target" in p for p in problems)
    assert ce.main([]) == 1
    err = capsys.readouterr().err
    assert "parity failed" in err
    assert "entangled tangle --force" in err


def test_expected_contents_fail_closed_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _create_repo_skeleton(tmp_path)

    # Empty target
    _make_fake_entangled(monkeypatch, targets={"control/site_contract/templates/.gitignore": ""})
    with pytest.raises(ce.EntangledCheckError, match="empty content"):
        ce.expected_literate_contents(repo_root=root)

    # Non-str target text
    _make_fake_entangled(monkeypatch, targets={"control/site_contract/templates/.gitignore": b"bytes"})
    with pytest.raises(ce.EntangledCheckError, match="non-str"):
        ce.expected_literate_contents(repo_root=root)

    # Duplicate normalized target
    _make_fake_entangled(
        monkeypatch,
        targets={
            "control/site_contract/templates/.gitignore": "a\n",
            "templates/.gitignore": "a\n",
        },
    )
    with pytest.raises(ce.EntangledCheckError, match="duplicate"):
        ce.expected_literate_contents(repo_root=root)

    # Path traversal in input_files()
    _make_fake_entangled(
        monkeypatch,
        targets={"control/site_contract/templates/.gitignore": "a\n"},
        input_files=[Path("../escape.md")],
    )
    with pytest.raises(ce.EntangledCheckError, match="unsafe path segment"):
        ce.expected_literate_contents(repo_root=root)

    # entangled.toml swapped during Document() load
    def _swap_cfg() -> None:
        cfg = root / "entangled.toml"
        old = cfg.read_bytes()
        tmp_cfg = root / "entangled.toml.new"
        tmp_cfg.write_bytes(old)
        os.replace(tmp_cfg, cfg)

    _make_fake_entangled(
        monkeypatch,
        targets={"control/site_contract/templates/.gitignore": "a\n"},
        on_document_init=_swap_cfg,
    )
    with pytest.raises(ce.EntangledCheckError, match="changed during load"):
        ce.expected_literate_contents(repo_root=root)


def test_main_missing_entangled_and_sanitized_errors(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("entangled.config", "entangled.interface", "entangled.io", "entangled.io.virtual"):
        monkeypatch.setitem(sys.modules, name, None)
    assert ce.main([]) == 1
    err = capsys.readouterr().err
    assert "entangled-cli missing: run `just test-venv`" in err
    assert "entangled tangle" not in err

    monkeypatch.setenv("HOME", "/tmp/bad\u2028home")
    assert ce.main([]) == 1
    err2 = capsys.readouterr().err
    assert "HOME" in err2 and "\u2028" not in err2

    monkeypatch.delenv("HOME", raising=False)
    secret_msg = _join("boom ", "Bea", "rer ", "tok12345678\x1b[31m")
    monkeypatch.setattr(ce, "_check_parity_with_count", lambda *, repo_root=None: ([secret_msg], 0))
    assert ce.main([]) == 1
    err3 = capsys.readouterr().err
    assert "tok12345678" not in err3 and "\x1b" not in err3


def test_production_module_hygiene() -> None:
    src_path = ROOT / "control" / "site_contract" / "check_entangled.py"
    source = src_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    assert "isinstance(" not in source
    assert "subprocess" not in source
    assert "shell=True" not in source
    assert "type: ignore" not in source
    assert "nosec" not in source
