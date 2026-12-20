from __future__ import annotations

import ast
import errno
import json
import os
import stat
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.site_contract import generate_registry_seeds as seeds


def _join(*parts: str) -> str:
    return "".join(parts)


def _scheme(name: str = "https") -> str:
    return _join(name, ":", "//")


def _uri_cred(user: str, secret: str, host: str, path: str = "", scheme: str = "https") -> str:
    return _join(_scheme(scheme), user, ":", secret, "@", host, path)


def _pem_begin(label: str = "") -> str:
    return _join("-" * 5, "BEGIN", " ", label)


def _pem_end(label: str = "") -> str:
    return _join("-" * 5, "END", " ", label)


def _auth_hdr(value: str, name: str = "Authorization") -> str:
    return _join(name, ": ", value)


# ---------------------------------------------------------------------------
# YAML strict loader tests
# ---------------------------------------------------------------------------


def test_yaml_rejects_duplicate_keys() -> None:
    with pytest.raises(seeds.RegistrySourceError, match="duplicate YAML key"):
        seeds._strict_yaml_load("port: 80\nport: 443\n", label="dup.yml")
    with pytest.raises(seeds.RegistrySourceError, match="duplicate YAML key"):
        seeds._strict_yaml_load("nested:\n  a: 1\n  a: 2\n", label="dup_nested.yml")
    with pytest.raises(seeds.RegistrySourceError, match="duplicate YAML key"):
        seeds._strict_yaml_load("flow: {a: 1, a: 2}\n", label="dup_flow.yml")
    with pytest.raises(seeds.RegistrySourceError, match="duplicate YAML key"):
        seeds._strict_yaml_load("1: first\ntrue: second\n", label="dup_bool_int.yml")


def test_yaml_rejects_anchors_aliases_and_merge() -> None:
    billion_laughs = "a: &a [lol, lol]\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: &d [*c, *c]\n"
    with pytest.raises(seeds.RegistrySourceError, match="anchor|alias"):
        seeds._strict_yaml_load(billion_laughs, label="laughs.yml")
    with pytest.raises(seeds.RegistrySourceError, match="anchor"):
        seeds._strict_yaml_load("base: &x 1\n", label="anchor_only.yml")
    with pytest.raises(seeds.RegistrySourceError, match="alias"):
        seeds._strict_yaml_load("ref: *missing\n", label="alias_only.yml")
    with pytest.raises(seeds.RegistrySourceError, match="merge|unsupported YAML tag"):
        seeds._strict_yaml_load("<<: {a: 1}\n", label="merge.yml")


def test_yaml_rejects_non_finite_floats_and_oversized_numbers() -> None:
    for payload in (
        "v: .nan\n",
        "v: .NaN\n",
        "v: .inf\n",
        "v: -.inf\n",
        "v: +.inf\n",
        "v: 1.0e+999\n",
        "v: !!float 1e999\n",
    ):
        with pytest.raises(seeds.RegistrySourceError, match="non-finite"):
            seeds._strict_yaml_load(payload, label="float.yml")
    huge_int = _join("v: ", "9" * 4301, "\n")
    with pytest.raises(seeds.RegistrySourceError, match="digit length"):
        seeds._strict_yaml_load(huge_int, label="huge_int.yml")
    with pytest.raises(seeds.RegistrySourceError, match="invalid YAML integer"):
        seeds._strict_yaml_load("v: !!int true\n", label="bool_tag_int.yml")
    with pytest.raises(seeds.RegistrySourceError, match="invalid YAML integer"):
        seeds._strict_yaml_load("v: 1:20\n", label="sexagesimal.yml")


def test_yaml_rejects_oversized_depth_nodes_and_multidoc() -> None:
    with pytest.raises(seeds.RegistrySourceError, match="maximum size"):
        seeds._strict_yaml_load("a: " + ("x" * (seeds._MAX_YAML_BYTES + 1)), label="big.yml")
    with pytest.raises(seeds.RegistrySourceError, match="depth"):
        seeds._strict_yaml_load(("[" * 65) + "1" + ("]" * 65), label="deep_flow.yml")
    block_deep = "".join((" " * (i * 2)) + f"k{i}:\n" for i in range(66)) + (" " * 132) + "1\n"
    with pytest.raises(seeds.RegistrySourceError, match="depth"):
        seeds._strict_yaml_load(block_deep, label="deep_block.yml")
    # Valid depth 64 succeeds.
    assert seeds._strict_yaml_load(("[" * 64) + "1" + ("]" * 64), label="depth64.yml") is not None
    many_nodes = "".join(f"k{i}: 1\n" for i in range(5500))
    with pytest.raises(seeds.RegistrySourceError, match="node count"):
        seeds._strict_yaml_load(many_nodes, label="nodes.yml")
    with pytest.raises(seeds.RegistrySourceError, match="invalid YAML"):
        seeds._strict_yaml_load("a: 1\n---\nb: 2\n", label="multidoc.yml")
    with pytest.raises(seeds.RegistrySourceError, match="NUL"):
        seeds._strict_yaml_load("a: 1\x00\n", label="nul.yml")
    with pytest.raises(seeds.RegistrySourceError, match="invalid Unicode"):
        seeds._strict_yaml_load("a: \ud800\n", label="surrogate.yml")


def test_yaml_rejects_control_chars_and_escaped_surrogates() -> None:
    for ctrl_payload in ("a: b\x07c\n", 'a: "\x07"\n', "# \x07\n", "a: \x1b[31mhi\x1b[0m\n"):
        with pytest.raises(seeds.RegistrySourceError, match="invalid YAML") as exc_info:
            seeds._strict_yaml_load(ctrl_payload, label="ctrl.yml")
        assert "\x07" not in str(exc_info.value)
        assert "\x1b" not in str(exc_info.value)

    for surrogate_payload in (
        'a: "\\uD800"\n',
        'a: "\\uDC00"\n',
        'a: "\\uDFFF"\n',
        'a: "\\U0000D800"\n',
        'a: "\\U0000DFFF"\n',
        'a: "\\uD83D\\uDE00"\n',
        '"\\uD800": 1\n',
        '["\\uD800"]\n',
        '!!null "\\uD800"\n',
    ):
        with pytest.raises(seeds.RegistrySourceError, match="invalid Unicode surrogate"):
            seeds._strict_yaml_load(surrogate_payload, label="esc_surrogate.yml")

    assert seeds._strict_yaml_load("a: '\\uD800'\n", label="single_lit.yml") == {"a": "\\uD800"}
    assert seeds._strict_yaml_load("a: '\\\\uD800'\n", label="single_esc_lit.yml") == {"a": "\\\\uD800"}
    assert seeds._strict_yaml_load('a: "\\\\uD800"\n', label="double_esc_lit.yml") == {"a": "\\uD800"}
    assert seeds._strict_yaml_load('a: "\\U0001F600"\n', label="valid_non_bmp.yml") == {"a": "\U0001f600"}


def test_yaml_rejects_bool_as_port_and_forbidden_tags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample = tmp_path / "svc.yml"
    sample.write_text("port_bool: true\nport_float: 8080.0\n", encoding="utf-8")
    monkeypatch.setattr(seeds, "REPO_ROOT", tmp_path)
    with pytest.raises(seeds.RegistrySourceError, match="boolean"):
        seeds._port_from_source({"file": "svc.yml", "yaml_path": "port_bool"})
    with pytest.raises(seeds.RegistrySourceError, match="not an integer"):
        seeds._port_from_source({"file": "svc.yml", "yaml_path": "port_float"})
    for tag_doc in ("s: !!set {a: null}\n", "b: !!binary R0lGODlh\n", "o: !!omap [a: 1]\n"):
        with pytest.raises(seeds.RegistrySourceError, match="unsupported YAML tag"):
            seeds._strict_yaml_load(tag_doc, label="tag.yml")


def test_port_and_path_validation_without_asserts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    smap = tmp_path / "registry_sources.yml"
    smap.write_text(
        "ports:\n  - service: bad\n    scope: control_node\n    bind: 127.0.0.1\n    source: oops\npaths: []\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(seeds, "SOURCE_MAP", smap)
    with pytest.raises(seeds.RegistrySourceError, match="mapping"):
        seeds.port_registry()

    smap.write_text("ports: []\npaths:\n  - source: oops\n", encoding="utf-8")
    with pytest.raises(seeds.RegistrySourceError, match="mapping"):
        seeds.path_registry()

    svc = tmp_path / "svc.yml"
    svc.write_text(
        "p_zero: 0\np_high: 65536\np_str_ok: '8080'\np_str_lead: '080'\np_str_plus: '+80'\np_txt: 123\np_jinja: '{{ other }}'\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(seeds, "REPO_ROOT", tmp_path)
    assert seeds._port_from_source({"file": "svc.yml", "yaml_path": "p_str_ok"}) == 8080
    for key in ("p_zero", "p_high"):
        with pytest.raises(seeds.RegistrySourceError, match="out of range"):
            seeds._port_from_source({"file": "svc.yml", "yaml_path": key})
    for key in ("p_str_lead", "p_str_plus"):
        with pytest.raises(seeds.RegistrySourceError, match="not an integer"):
            seeds._port_from_source({"file": "svc.yml", "yaml_path": key})
    with pytest.raises(seeds.RegistrySourceError, match="not text"):
        seeds._path_from_source({"file": "svc.yml", "yaml_path": "p_txt"})
    with pytest.raises(seeds.RegistrySourceError, match="unsupported Jinja"):
        seeds._path_from_source({"file": "svc.yml", "yaml_path": "p_jinja"})


# ---------------------------------------------------------------------------
# JSON pre-parse gate (loads=0) & strict hooks
# ---------------------------------------------------------------------------


def test_json_preparse_gate_blocks_bombs_before_loads(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    real_loads = json.loads

    def counting_loads(s: str, *args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        return real_loads(s)

    monkeypatch.setattr(seeds.json, "loads", counting_loads)

    bomb_50k = _join("[", "0," * 25000, "0]")
    depth_200 = _join("[" * 200, "1", "]" * 200)
    d4301 = "1" * 4301
    surrogate_esc = r'"\ud800"'
    surrogate_raw = '"\ud800"'
    escape_bomb = _join('"', r"\"" * 10001, '"')
    exp_bomb = "1e400"

    for name, payload in (
        ("bomb_50k", bomb_50k),
        ("depth_200", depth_200),
        ("d4301", d4301),
        ("surrogate_esc", surrogate_esc),
        ("surrogate_raw", surrogate_raw),
        ("escape_bomb", escape_bomb),
        ("exp_bomb", exp_bomb),
        ("nan", "NaN"),
        ("trailing_comma", "[1,]"),
        ("leading_zero", "01"),
        ("ctrl_in_str", '"a\x01b"'),
        ("bad_escape", r'"\x20"'),
        ("low_surrogate", r'"\udc00"'),
        ("unpaired_pair", r'"\ud800\u0041"'),
    ):
        calls = 0
        with pytest.raises(seeds.RegistrySourceError, match=r".+"):
            seeds._strict_json_loads(payload, label=name)
        assert calls == 0, f"json.loads was called for {name}"


def test_json_valid_surrogate_pair_depth64_and_hooks() -> None:
    valid_pair = seeds._strict_json_loads(r'{"emoji": "\ud83d\ude00"}', label="ok_pair")
    assert valid_pair == {"emoji": "\U0001f600"}
    assert seeds._strict_json_loads(("[" * 64) + "1" + ("]" * 64), label="depth64") is not None
    with pytest.raises(seeds.RegistrySourceError, match="depth"):
        seeds._strict_json_loads(("[" * 65) + "1" + ("]" * 65), label="depth65")
    with pytest.raises(seeds.RegistrySourceError, match="duplicate JSON key"):
        seeds._strict_json_loads('{"a": 1, "a": 2}', label="dup")
    with pytest.raises(seeds.RegistrySourceError, match="non-finite"):
        seeds._json_parse_constant("Infinity")
    with pytest.raises(seeds.RegistrySourceError, match="non-finite"):
        seeds._json_parse_float("1e400")
    with pytest.raises(seeds.RegistrySourceError, match="digit length"):
        seeds._json_parse_int("9" * 4301)


# ---------------------------------------------------------------------------
# URL & regex bounds
# ---------------------------------------------------------------------------


def test_url_strict_bounds_and_redacted_errors() -> None:
    assert seeds._extract_url_port(_join(_scheme("http"), "localhost:8080"), label="ok") == 8080
    assert seeds._extract_url_port(_join(_scheme("http"), "[::1]:8443/health"), label="v6") == 8443
    assert seeds._extract_url_port(_join(_scheme("ssh"), "mac.example.test:22"), label="ssh") == 22

    bad_urls = [
        _join(_scheme("javascript"), "alert(1)"),
        _join(_scheme("file"), "/etc/hosts"),
        _join(_scheme("http"), "example.test"),
        _join(_scheme("http"), "example.test:0"),
        _join(_scheme("http"), "example.test:65536"),
        _join(_scheme("http"), "example.test:080"),
        _join(_scheme("http"), "example.test:/"),
        _join(_scheme("http"), "bad_host:8080"),
        _join(_scheme("http"), "-bad.example.test:8080"),
        _join(_scheme("http"), "ex%20.test:8080"),
        _join(_scheme("http"), "example.test\\@evil.test:8080"),
        _join(_scheme("http"), "example.test:8080\nX"),
        _join(_scheme("http"), "a" * 2049, ":80"),
    ]
    for url in bad_urls:
        with pytest.raises(seeds.RegistrySourceError):
            seeds._extract_url_port(url, label="bad")

    secret = "s3cr3tVal99"
    cred_url = _uri_cred("alice", secret, "evil.test:8080", "/p", scheme="http")
    with pytest.raises(seeds.RegistrySourceError) as exc_info:
        seeds._extract_url_port(cred_url, label="cred")
    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_regex_bounds_and_50k_linear(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(seeds, "REPO_ROOT", tmp_path)
    txt = tmp_path / "doc.md"
    txt.write_text("wireless ADB (port 5555)\n", encoding="utf-8")
    assert seeds._load_source_value({"file": "doc.md", "regex": r"wireless ADB \(port ([0-9]+)\)"}) == "5555"
    with pytest.raises(seeds.RegistrySourceError, match="invalid regex"):
        seeds._load_source_value({"file": "doc.md", "regex": "(" * 600})
    with pytest.raises(seeds.RegistrySourceError, match="invalid regex"):
        seeds._load_source_value({"file": "doc.md", "regex": "[unclosed"})
    with pytest.raises(seeds.RegistrySourceError, match="single text group"):
        seeds._load_source_value({"file": "doc.md", "regex": r"(wireless) (ADB)"})

    payload_home = _join("{{", " " * 50000)
    t0 = time.perf_counter()
    assert seeds._HOME_LOOKUP.sub("~", payload_home) == payload_home
    assert time.perf_counter() - t0 < 0.1

    payload_def = _join("default(", " " * 50000)
    t0 = time.perf_counter()
    assert seeds._JINJA_DEFAULT_INTEGER.findall(payload_def) == []
    assert time.perf_counter() - t0 < 0.1

    payload_def_digits = _join("default(", "9" * 50000, "x")
    t0 = time.perf_counter()
    assert seeds._JINJA_DEFAULT_INTEGER.findall(payload_def_digits) == []
    assert time.perf_counter() - t0 < 0.1


# ---------------------------------------------------------------------------
# File I/O: dir_fd, O_NOFOLLOW, atomic write, macOS root alias helper
# ---------------------------------------------------------------------------


def test_file_io_rejects_symlinks_traversal_and_oversized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(seeds, "REPO_ROOT", tmp_path)
    secret_file = tmp_path / "real.yml"
    secret_file.write_text("port: 8080\n", encoding="utf-8")
    link = tmp_path / "link.yml"
    link.symlink_to(secret_file)
    with pytest.raises(seeds.RegistrySourceError, match="cannot read file safely"):
        seeds._read_repo_file("link.yml")

    sub_dir = tmp_path / "real_dir"
    sub_dir.mkdir()
    (sub_dir / "x.yml").write_text("port: 8081\n", encoding="utf-8")
    dir_link = tmp_path / "dir_link"
    dir_link.symlink_to(sub_dir)
    with pytest.raises(seeds.RegistrySourceError, match="cannot open source directory safely"):
        seeds._read_repo_file("dir_link/x.yml")

    for bad_rel in ("../outside.yml", "/etc/hosts", "a/../../b.yml", "a\\b.yml", "", ".", "a//b.yml", "a\x00b.yml"):
        with pytest.raises(seeds.RegistrySourceError):
            seeds._read_repo_file(bad_rel)

    big = tmp_path / "big.yml"
    big.write_bytes(b"x" * 128)
    with pytest.raises(seeds.RegistrySourceError, match="maximum size"):
        seeds._read_repo_file("big.yml", max_bytes=64)

    fifo = tmp_path / "pipe.yml"
    os.mkfifo(fifo)
    with pytest.raises(seeds.RegistrySourceError, match="regular file"):
        seeds._read_repo_file("pipe.yml")


def test_atomic_write_modes_symlink_refusal_and_fsync_tolerances(tmp_path: Path) -> None:
    new_file = tmp_path / "sub" / "ports.yml"
    seeds._atomic_write_text(new_file, "a: 1\n", mode=0o600, preserve_readable_mode=True)
    assert new_file.read_text(encoding="utf-8") == "a: 1\n"
    assert stat.S_IMODE(new_file.stat().st_mode) == 0o600

    # Existing world-readable template keeps 0o644 when preserve_readable_mode=True.
    os.chmod(new_file, 0o644)
    seeds._atomic_write_text(new_file, "a: 2\n", mode=0o600, preserve_readable_mode=True)
    assert new_file.read_text(encoding="utf-8") == "a: 2\n"
    assert stat.S_IMODE(new_file.stat().st_mode) == 0o644

    # Symlink target is refused.
    sym = tmp_path / "sym.yml"
    sym.symlink_to(new_file)
    with pytest.raises(seeds.RegistrySourceError, match="symlink"):
        seeds._atomic_write_text(sym, "evil: true\n")

    # _fsync_dir_fd tolerates EINVAL, EROFS, ENOTSUP, EOPNOTSUPP, and re-raises EIO.
    for ign in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
        with patch.object(seeds.os, "fsync", side_effect=OSError(ign, "ignored")):
            seeds._fsync_dir_fd(3)
    with patch.object(seeds.os, "fsync", side_effect=OSError(errno.EIO, "disk error")):
        with pytest.raises(OSError) as exc_info:
            seeds._fsync_dir_fd(3)
        assert exc_info.value.errno == errno.EIO


def _make_stat(mode: int, uid: int = 0) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


@pytest.mark.parametrize(
    ("part", "target", "priv_mode", "part_mode"),
    [
        ("var", "private/var", stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o755),
        ("etc", "/private/etc", stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o755),
        ("tmp", "private/tmp", stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o1777),
        ("tmp", "/private/tmp", stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o1777),
    ],
)
def test_darwin_root_alias_accepts_trusted_targets(
    monkeypatch: pytest.MonkeyPatch,
    part: str,
    target: str,
    priv_mode: int,
    part_mode: int,
) -> None:
    monkeypatch.setattr(seeds.sys, "platform", "darwin")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    opened: list[tuple[str, int, int | None]] = []
    closed: list[int] = []

    def fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
        assert flags & os.O_NOFOLLOW
        opened.append((path, flags, dir_fd))
        if path == "private":
            assert dir_fd == 10
            return 20
        assert path == part and dir_fd == 20
        return 30

    def fake_fstat(fd: int) -> os.stat_result:
        return _make_stat(priv_mode if fd == 20 else part_mode, uid=0)

    monkeypatch.setattr(seeds.os, "lstat", lambda p, dir_fd=None: _make_stat(stat.S_IFLNK | 0o755, uid=0))
    monkeypatch.setattr(seeds.os, "readlink", lambda p, dir_fd=None: target)
    monkeypatch.setattr(seeds.os, "open", fake_open)
    monkeypatch.setattr(seeds.os, "fstat", fake_fstat)
    monkeypatch.setattr(seeds.os, "close", lambda fd: closed.append(fd))

    assert seeds._open_darwin_root_alias(10, part, dir_flags) == 30
    assert [entry[0] for entry in opened] == ["private", part]
    assert closed == [20]


@pytest.mark.parametrize(
    ("platform", "part", "lstat_res", "target", "priv_stat", "part_stat"),
    [
        (
            "linux",
            "var",
            _make_stat(stat.S_IFLNK | 0o755, 0),
            "private/var",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            _make_stat(stat.S_IFDIR | 0o755, 0),
        ),
        (
            "darwin",
            "opt",
            _make_stat(stat.S_IFLNK | 0o755, 0),
            "private/opt",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            _make_stat(stat.S_IFDIR | 0o755, 0),
        ),
        (
            "darwin",
            "var",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            "private/var",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            _make_stat(stat.S_IFDIR | 0o755, 0),
        ),
        (
            "darwin",
            "var",
            _make_stat(stat.S_IFLNK | 0o755, 1000),
            "private/var",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            _make_stat(stat.S_IFDIR | 0o755, 0),
        ),
        (
            "darwin",
            "var",
            _make_stat(stat.S_IFLNK | 0o755, 0),
            "/evil/var",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            _make_stat(stat.S_IFDIR | 0o755, 0),
        ),
        (
            "darwin",
            "var",
            _make_stat(stat.S_IFLNK | 0o755, 0),
            "private/var",
            _make_stat(stat.S_IFDIR | 0o775, 0),
            _make_stat(stat.S_IFDIR | 0o755, 0),
        ),
        (
            "darwin",
            "var",
            _make_stat(stat.S_IFLNK | 0o755, 0),
            "private/var",
            _make_stat(stat.S_IFDIR | 0o755, 1000),
            _make_stat(stat.S_IFDIR | 0o755, 0),
        ),
        (
            "darwin",
            "var",
            _make_stat(stat.S_IFLNK | 0o755, 0),
            "private/var",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            _make_stat(stat.S_IFDIR | 0o1777, 0),
        ),
        (
            "darwin",
            "etc",
            _make_stat(stat.S_IFLNK | 0o755, 0),
            "private/etc",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            _make_stat(stat.S_IFDIR | 0o775, 0),
        ),
        (
            "darwin",
            "tmp",
            _make_stat(stat.S_IFLNK | 0o755, 0),
            "private/tmp",
            _make_stat(stat.S_IFDIR | 0o755, 0),
            _make_stat(stat.S_IFDIR | 0o755, 0),
        ),
    ],
)
def test_darwin_root_alias_rejects_untrusted_cases(
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    part: str,
    lstat_res: os.stat_result,
    target: str,
    priv_stat: os.stat_result,
    part_stat: os.stat_result,
) -> None:
    monkeypatch.setattr(seeds.sys, "platform", platform)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    monkeypatch.setattr(seeds.os, "lstat", lambda p, dir_fd=None: lstat_res)
    monkeypatch.setattr(seeds.os, "readlink", lambda p, dir_fd=None: target)
    monkeypatch.setattr(seeds.os, "open", lambda p, flags, dir_fd=None: 20 if p == "private" else 30)
    monkeypatch.setattr(seeds.os, "fstat", lambda fd: priv_stat if fd == 20 else part_stat)
    monkeypatch.setattr(seeds.os, "close", lambda fd: None)

    with pytest.raises(seeds.RegistrySourceError):
        seeds._open_darwin_root_alias(10, part, dir_flags)


# ---------------------------------------------------------------------------
# O(N) sanitizer: 46 secret probes, 22 ANSI probes, 7 preservation probes, idempotency
# ---------------------------------------------------------------------------


def _build_secret_probes() -> list[tuple[str, str]]:
    br = _join("Be", "arer")
    bs = _join("Ba", "sic")
    dg = _join("Dig", "est")
    hk = _join("Ha", "wk")
    aw = _join("AW", "S4-HMAC-SHA256")
    ak = _join("AK", "IA", "EXAMPLEKEY01")
    as_id = _join("AS", "IA", "EXAMPLEKEY02")
    req = _join("aws4", "_request")
    exid = _join("EX", "ID1")
    s = "S3cr3tTok"
    return [
        # Authority & URL userinfo (16)
        (_uri_cred("usr", "pwA1", "example.test", "/p"), "pwA1"),
        (_uri_cred("usr", "pwA2,semi;x", "example.test", "/p"), "pwA2"),
        (
            _uri_cred("usr", "pwA3", "s.test", "/p", "http")
            + ","
            + _uri_cred("u2", "pwA4", "example.com", "/q", "http"),
            "pwA4",
        ),
        (
            _uri_cred("usr", "pwA5", "s.test", "/p", "http")
            + ";"
            + _uri_cred("u2", "pwA6", "example.com", "/q", "http"),
            "pwA6",
        ),
        (_uri_cred("u1", "pwA7", "s.test", "/next=" + _uri_cred("u2", "pwA8", "evil.test", "/x", "go_http")), "pwA8"),
        (_uri_cred("u", "pwA9", "s", "/w@evil.test/p"), "pwA9"),
        (_uri_cred("u", "pwA10", "s", "/w@evil.test/p"), "w@"),
        (_uri_cred("u", "pwA11", "s.test", "/w@evil.test/p"), "pwA11"),
        (_uri_cred("u", "pwA12", "s.test", "/w@evil.test/p"), "w@"),
        (_join("alice", "/", exid, "@evil.test"), exid),
        (_join("usr", ":/@example.test"), "usr"),
        (_join("usr", "://@example.test"), "usr"),
        (_uri_cred("usr", "pwA13", "example.test", "/@alice/repo"), "pwA13"),
        (_join(_scheme("http"), "u%3A", "pwA14", "%40example.test/p"), "pwA14"),
        (_uri_cred("u", "pwA15", "example.test", "/p") + ", " + _uri_cred("u", "pwA16", "example.com", "/q"), "pwA16"),
        (_join("u:pwA17@s/w@evil.test/p"), "pwA17"),
        # Matrix params (4)
        (_join(_scheme(), "example.test/app;jsessionid=", s, "1"), s + "1"),
        (_join(_scheme(), "example.test/app;phpsessid=", s, "2"), s + "2"),
        (_join("/login;jsessionid=", s, "3;theme=dark"), s + "3"),
        (
            _join(_scheme(), "example.test/a;jsessionid=", s, "4,", _scheme(), "example.com/b;phpsessid=", s, "5"),
            s + "5",
        ),
        # Query/fragment & pct-unquoting (10)
        (_join("?token=", s, "6"), s + "6"),
        (_join("?access%255Ftoken=", s, "7"), s + "7"),
        (_join("?next=", "https%3A%2F%2Fu%3A", "pwQ1", "%40evil.test%2Fp"), "pwQ1"),
        (_join("?next=", "https%253A%252F%252Fu%253A", "pwQ2", "%2540evil.test%252Fp"), "pwQ2"),
        (_join(_scheme(), "example.test/cb%2523access_token%253D", s, "8"), s + "8"),
        (_join(_scheme(), "example.test/cb%2523token%253D", s, "9"), s + "9"),
        (_join("#access_token=", s, "10"), s + "10"),
        (_join(_scheme(), "example.test/p?api_key=", s, "11&page=2"), s + "11"),
        (_join(_scheme(), "example.test/p?x_amz_signature=", s, "12"), s + "12"),
        (_join("?client-secret=", s, "13&sort=asc"), s + "13"),
        # Auth & Proxy-Auth headers (12)
        (_auth_hdr("x"), ": x"),
        (_auth_hdr("abc"), ": abc"),
        (_auth_hdr(_join(br, " ", s, "14")), s + "14"),
        (_auth_hdr(_join(bs, " ", s, "15")), s + "15"),
        (_auth_hdr(_join("Custom ", '"foo\\"bar_', s, '16"')), s + "16"),
        (_auth_hdr(_join(dg, ' username="u", realm="r", res', 'ponse="', s, '17"')), s + "17"),
        (_auth_hdr(_join(hk, ' id="i", ts="1", nonce="n", m', 'ac="', s, '18"')), s + "18"),
        (
            _auth_hdr(
                _join(
                    aw,
                    " Cred",
                    "ential=",
                    ak,
                    "/20260101/us-east-1/s3/",
                    req,
                    ", SignedHeaders=host, Sign",
                    "ature=",
                    s,
                    "19",
                )
            ),
            s + "19",
        ),
        (_auth_hdr(_join(br, " ", s, "20"), name="Proxy-Authorization"), s + "20"),
        (
            _auth_hdr(
                _join(
                    aw,
                    " Cred",
                    "ential=",
                    as_id,
                    "/20260101/us-east-1/s3/",
                    req,
                    ",\n SignedHeaders=host,\n Sign",
                    "ature=",
                    s,
                    "21",
                ),
                name="Proxy-Authorization",
            ),
            s + "21",
        ),
        (_join('{"Authorization": "', br, " ", s, '22", "Accept": "json"}'), s + "22"),
        (_join("authorization: ", s, "23, Host: example.test"), s + "23"),
        # PEM blocks & bare markers (4)
        (_join(_pem_begin("PRIVATE KEY"), "-" * 5, "\n", s, "24\n", _pem_end("PRIVATE KEY"), "-" * 5), s + "24"),
        (
            _join(
                "lead ",
                _pem_begin("RSA PRIVATE KEY"),
                "-" * 5,
                "\n",
                s,
                "25\n",
                _pem_end("RSA PRIVATE KEY"),
                "-" * 5,
                " tail",
            ),
            s + "25",
        ),
        (_join(_pem_begin("EC PRIVATE KEY"), "-" * 5, "\n", s, "26"), s + "26"),
        (_join("prefix ", _pem_begin(""), s, "27"), s + "27"),
    ]


def test_sanitizer_46_secret_probes_and_idempotency() -> None:
    probes = _build_secret_probes()
    assert len(probes) == 46
    for idx, (raw, leaked) in enumerate(probes):
        once = seeds._sanitize_diag(raw)
        twice = seeds._sanitize_diag(once)
        assert leaked not in once, f"probe {idx} leaked {leaked!r}: {once!r}"
        assert "[REDACTED]" in once, f"probe {idx} missing redaction marker: {once!r}"
        assert twice == once, f"probe {idx} not idempotent: {once!r} vs {twice!r}"
        assert "]]" not in twice or raw.endswith("]"), f"probe {idx} doubled bracket: {twice!r}"
    # Bracket-wrapped values must stay idempotent without ']]' doubling.
    for wrapped, expected_wrapped in (
        (_join("[?token=S3cr3tWrap]"), "[?token=[REDACTED]]"),
        (_join("[", _uri_cred("u", "pwWrap", "example.test", "/p"), "]"), "[https://[REDACTED]@example.test/p]"),
        (_join("[", _auth_hdr("pwWrap2"), "]"), "[Authorization: [REDACTED]]"),
    ):
        once = seeds._sanitize_diag(wrapped)
        twice = seeds._sanitize_diag(once)
        assert once == expected_wrapped
        assert twice == once


def test_sanitizer_22_ansi_and_control_probes() -> None:
    probes: list[tuple[str, str]] = [
        ("\x1b[31mhi\x1b[0m", "hi"),
        ("\x1b[1;32;40mok\x1b[m", "ok"),
        ("\x1b[?25lcursor\x1b[?25h", "cursor"),
        ("\x9b31mC1\x9b0m", "C1"),
        ("\x1b[31", ""),
        ("\x9b31", ""),
        ("\x1b[31\x1b[32mabort", "abort"),
        ("\x1b[31\x18can", "can"),
        ("\x1b[31\x1asub", "sub"),
        ("\x1b]0;line1\nline2\x1b\\osc", "osc"),
        ("\x1b]0;title\x07bel", "bel"),
        ("\x9d0;l1\nl2\x9cc1osc", "c1osc"),
        ("\x1bPdcs1\ndcs2\x1b\\dcs", "dcs"),
        ("\x90c1dcs1\nc1dcs2\x9cok", "ok"),
        ("\x1bXsos1\nsos2\x1b\\sos", "sos"),
        ("\x98c1sos1\nc1sos2\x9cok", "ok"),
        ("\x1b^pm1\npm2\x1b\\pm", "pm"),
        ("\x9ec1pm1\nc1pm2\x9cok", "ok"),
        ("\x1b_apc1\napc2\x1b\\apc", "apc"),
        ("\x9fc1apc1\nc1apc2\x9cok", "ok"),
        ("\x1b/def", "/def"),
        ("a\x00\x01\x07\x08\x0b\x0c\r\x1f\x7f\x80\x85\x9ab\x1b(B", "ab"),
    ]
    assert len(probes) == 22
    for idx, (raw, expected) in enumerate(probes):
        actual = seeds._sanitize_diag(raw)
        assert actual == expected, f"ANSI probe {idx}: expected {expected!r}, got {actual!r}"
        assert seeds._sanitize_diag(actual) == actual


def test_sanitizer_7_preservation_probes() -> None:
    preserved = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        _join(_scheme("https"), "example.test/@alice/repo?page=2&sort=asc#section-2"),
    ]
    assert len(preserved) == 7
    for item in preserved:
        assert seeds._sanitize_diag(item) == item


def test_sanitizer_18_50k_linear_benchmarks() -> None:
    br = _join("Be", "arer ")
    cases = [
        ("comma_urls", (_uri_cred("u", "pw", "h.test") + ",") * 2600),
        ("semi_urls", (_uri_cred("u", "pw", "h.test") + ";") * 2600),
        ("comma_plain_urls", (_scheme("http") + "h.test/p,") * 3000),
        ("semi_plain_urls", (_scheme("http") + "h.test/p;") * 3000),
        ("bare_at_slash", "a@b.test/" * 5555),
        ("pct_25", "%25" * 16666),
        ("bare_qf", "?a=1&" * 10000),
        ("pem_begin_single", _pem_begin("") * 5950),
        ("pem_begin_lines", (_pem_begin("") + "\n") * 5950),
        ("csi_unterm", "\x1b[" + ("1;" * 25000)),
        ("osc_lines", "\x1b]0;" + ("x\n" * 25000)),
        ("auth_lines", (_auth_hdr(br + "tok") + "\n") * 2000),
        ("auth_commas", _auth_hdr("a," * 25000)),
        ("nested_go_scheme", (_scheme("go_http") + "h.test/") * 3300),
        ("matrix_params", (_scheme("http") + "h.test/a;v=1") * 2600),
        ("hash_sections", "#section-2 " * 4545),
        ("ipv6_handles", "[::1]:8080/@alice/repo " * 2173),
        ("pct_encoded_q", "a%20b" * 10000),
    ]
    assert len(cases) == 18
    for name, payload in cases:
        t0 = time.perf_counter()
        out = seeds._sanitize_diag(payload)
        elapsed = time.perf_counter() - t0
        assert isinstance(out, str)
        assert elapsed < 0.1, f"benchmark {name} took {elapsed:.4f}s (limit 0.1s)"


# ---------------------------------------------------------------------------
# Static AST hygiene check
# ---------------------------------------------------------------------------


def test_target_script_python310_ast_and_no_prod_assert_or_primitive_isinstance() -> None:
    target = ROOT / "control" / "site_contract" / "generate_registry_seeds.py"
    source = target.read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 10))
    assert not [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    prim_names = {"int", "float", "str", "bytes", "bool"}
    bad_isinstance: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "isinstance":
            if len(node.args) >= 2:
                arg2 = node.args[1]
                if isinstance(arg2, ast.Name) and arg2.id in prim_names:
                    bad_isinstance.append(node.lineno)
                elif isinstance(arg2, ast.Tuple):
                    for elt in arg2.elts:
                        if isinstance(elt, ast.Name) and elt.id in prim_names:
                            bad_isinstance.append(node.lineno)
    assert bad_isinstance == []


def test_write_seeds_and_main_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tpl_dir = tmp_path / "templates" / "registry"
    monkeypatch.setattr(seeds, "TEMPLATE_DIR", tpl_dir)
    monkeypatch.setattr(sys, "argv", ["generate_registry_seeds"])
    assert seeds.main() == 0
    expected = seeds.rendered_seeds()
    for name, content in expected.items():
        assert (tpl_dir / name).read_text(encoding="utf-8") == content

    monkeypatch.setattr(sys, "argv", ["generate_registry_seeds", "--check"])
    assert seeds.main() == 0

    (tpl_dir / "ports.yml").write_text("stale: true\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        seeds.main()
    assert exc_info.value.code == 2

    # Bracketed non-IPv6 with colon and secret query param stays clean and idempotent.
    raw = "[foo:bar?token=s3cr3tColon]"
    once = seeds._sanitize_diag(raw)
    assert "s3cr3tColon" not in once
    assert once == "[foo:bar?token=[REDACTED]]"
    assert seeds._sanitize_diag(once) == once
