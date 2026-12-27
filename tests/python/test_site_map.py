"""Unit and adversarial tests for ``control.site_contract.site_map``."""

from __future__ import annotations

import errno
import os
import stat
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.site_contract import site_map as sm


class _StrSub(str):
    pass


class _BytesPathLike:
    def __fspath__(self) -> bytes:
        return b"site-map.yml"


class _RaisingPathLike:
    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    def __fspath__(self) -> str:
        raise self._exc


def _make_site(tmp_path: Path) -> tuple[Path, Path]:
    site = tmp_path / "site"
    site.mkdir()
    product = tmp_path / "product"
    product.mkdir()
    return site, product


def _build_url(
    scheme: str,
    host: str,
    *,
    user: str = "",
    pass_part: str = "",
    path: str = "",
    query: str = "",
    frag: str = "",
) -> str:
    auth = ""
    if user or pass_part:
        auth = user + ":" + pass_part + "@"
    out = scheme + "://" + auth + host + path
    if query:
        out += "?" + query
    if frag:
        out += "#" + frag
    return out


def _build_pem(label: str, body: str, *, closed: bool = True) -> str:
    dashes = "-" * 5
    lines = [f"{dashes}BEGIN {label}{dashes}", body]
    if closed:
        lines.append(f"{dashes}END {label}{dashes}")
    return "\n".join(lines)


def _join(*parts: str) -> str:
    return "".join(parts)


def _assert_no_controls(text: str) -> None:
    assert all(0x20 <= ord(ch) and not (0x7F <= ord(ch) <= 0x9F) for ch in text), repr(text)


# --- happy paths & compatibility -------------------------------------------


def test_load_site_map_defaults_when_absent(tmp_path: Path) -> None:
    site, product = _make_site(tmp_path)
    loaded = sm.load_site_map(site_dir=site, product_root=product)
    assert loaded.site_dir == site.resolve()
    assert loaded.source is None
    assert loaded.relative_path("inventory") == "inventory/hosts.yml"
    assert loaded.relative_path("registry_ports") == "registry/ports.yml"
    assert loaded.relative_path("registry_paths") == "registry/paths.yml"
    assert loaded.serverapps == {}


def test_load_site_map_auto_discovers_and_preserves_yaml_11_modes(tmp_path: Path) -> None:
    site, product = _make_site(tmp_path)
    map_file = site / sm.MAP_FILENAME
    map_file.write_text(
        "contract_version: 1\n"
        "paths:\n"
        "  inventory: &inv custom/hosts.yml\n"
        "serverapps:\n"
        "  caddy:\n"
        "    mode: off\n"
        "  vector:\n"
        "    mode: no\n"
        "  grafana:\n"
        "    mode: null\n"
        "  olivetin:\n"
        "    mode: 'own'\n"
        "  openobserve:\n"
        "    config: *inv\n",
        encoding="utf-8",
    )
    loaded = sm.load_site_map(site_dir=site, product_root=product)
    assert loaded.source == map_file.resolve()
    assert loaded.relative_path("inventory") == "custom/hosts.yml"
    assert loaded.serverapps["caddy"].mode == "off"
    assert loaded.serverapps["vector"].mode == "off"
    assert loaded.serverapps["grafana"].mode is None
    assert loaded.serverapps["olivetin"].mode == "own"
    assert loaded.serverapps["openobserve"].config == (site / "custom/hosts.yml").resolve()


def test_load_site_map_explicit_relative_and_blank_map_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site, product = _make_site(tmp_path)
    custom_map = tmp_path / "explicit.yml"
    custom_map.write_text("contract_version: 1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    loaded = sm.load_site_map(site_dir=site, product_root=product, map_path="explicit.yml")
    assert loaded.source == custom_map.resolve()

    blank = sm.load_site_map(site_dir=site, product_root=product, map_path="   ")
    assert blank.source is None


def test_load_site_map_site_dir_symlink_resolves_for_auto_discover(tmp_path: Path) -> None:
    real_site, product = _make_site(tmp_path)
    (real_site / sm.MAP_FILENAME).write_text("contract_version: 1\n", encoding="utf-8")
    link = tmp_path / "site-link"
    link.symlink_to(real_site, target_is_directory=True)
    loaded = sm.load_site_map(site_dir=link, product_root=product)
    assert loaded.site_dir == real_site.resolve()
    assert loaded.source == (real_site / sm.MAP_FILENAME).resolve()


def test_strict_loader_does_not_mutate_global_safeloader() -> None:
    assert yaml.SafeLoader.yaml_constructors["tag:yaml.org,2002:int"] is not sm._StrictSiteMapLoader._construct_int
    assert yaml.SafeLoader.yaml_constructors["tag:yaml.org,2002:float"] is not sm._StrictSiteMapLoader._construct_float
    assert yaml.SafeLoader.yaml_constructors["tag:yaml.org,2002:str"] is not sm._StrictSiteMapLoader._construct_str


# --- path and HOME validation ----------------------------------------------


@pytest.mark.parametrize(
    "bad_arg",
    [
        123,
        b"site",
        _StrSub("site"),
        _BytesPathLike(),
        _RaisingPathLike(TypeError("bad")),
        _RaisingPathLike(ValueError("bad")),
        "",
        "   ",
        "bad\x00path",
        "bad\npath",
        "bad\x1b[31mpath",
        "bad\x7fpath",
        "bad\x85path",
        "bad\ud800path",
    ],
)
def test_load_site_map_rejects_invalid_site_dir_and_product_root(tmp_path: Path, bad_arg: Any) -> None:
    site, product = _make_site(tmp_path)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=bad_arg, product_root=product)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=bad_arg)


@pytest.mark.parametrize(
    "bad_map",
    [
        123,
        b"map.yml",
        _StrSub("map.yml"),
        _BytesPathLike(),
        _RaisingPathLike(ValueError("bad")),
        "map\x00.yml",
        "map\n.yml",
        "map\x1b.yml",
        "map\x7f.yml",
        "map\x9b.yml",
        "map\ud800.yml",
    ],
)
def test_load_site_map_rejects_invalid_map_path(tmp_path: Path, bad_map: Any) -> None:
    site, product = _make_site(tmp_path)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path=bad_map)


@pytest.mark.parametrize("bad_home", ["", "   ", "relative/home", "~/nested", "bad\x00home", "bad\nhome"])
def test_tilde_fails_closed_when_home_present_and_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_home: str
) -> None:
    site, product = _make_site(tmp_path)
    monkeypatch.setattr(os, "environ", {"HOME": bad_home})
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path="~/site-map.yml")
    with pytest.raises(sm.SiteMapError):
        sm._resolve_serverapp_path(
            app="caddy", key="config", value="~/Caddyfile", site_dir=site.resolve(), product_root=product.resolve()
        )


def test_tilde_falls_back_only_when_home_absent_and_double_slash_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site, product = _make_site(tmp_path)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    resolved = sm._resolve_serverapp_path(
        app="caddy", key="config", value="~//Caddyfile", site_dir=site.resolve(), product_root=product.resolve()
    )
    assert resolved == (fake_home / "Caddyfile").resolve()

    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.setattr(Path, "expanduser", lambda self: fake_home if str(self) == "~" else self)
    resolved_no_home = sm._resolve_serverapp_path(
        app="caddy", key="config", value="~/Caddyfile", site_dir=site.resolve(), product_root=product.resolve()
    )
    assert resolved_no_home == (fake_home / "Caddyfile").resolve()

    with pytest.raises(sm.SiteMapError):
        sm._resolve_serverapp_path(
            app="caddy",
            key="config",
            value="~definitely_no_such_user_9f8e7d6c/cfg",
            site_dir=site.resolve(),
            product_root=product.resolve(),
        )


def test_symlink_loops_wrapped_in_site_map_error(tmp_path: Path) -> None:
    site, product = _make_site(tmp_path)
    loop_a = site / "loop_a"
    loop_b = site / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)

    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=loop_a, product_root=product)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=loop_a)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path=loop_a)
    with pytest.raises(sm.SiteMapError):
        sm.is_physically_within(loop_a, site)
    with pytest.raises(sm.SiteMapError):
        sm._resolve_contract_path(
            key="inventory", value="loop_a", site_dir=site.resolve(), product_root=product.resolve()
        )
    with pytest.raises(sm.SiteMapError):
        sm._resolve_serverapp_path(
            app="caddy", key="config", value="loop_a", site_dir=site.resolve(), product_root=product.resolve()
        )


# --- bounded dir_fd / O_NOFOLLOW regular-file reads ------------------------


def test_read_bounded_rejects_symlinks_dangling_dir_fifo_and_trailing_slash(tmp_path: Path) -> None:
    site, product = _make_site(tmp_path)
    real_map = tmp_path / "real.yml"
    real_map.write_text("contract_version: 1\n", encoding="utf-8")

    # Symlink leaf auto-discovered
    sym_map = site / sm.MAP_FILENAME
    sym_map.symlink_to(real_map)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path=sym_map)
    sym_map.unlink()

    # Dangling symlink auto-discovered must fail closed
    sym_map.symlink_to(tmp_path / "missing.yml")
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product)
    sym_map.unlink()

    # Symlink parent directory on explicit map_path
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "map.yml").write_text("contract_version: 1\n", encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path=link_dir / "map.yml")

    # Directory and trailing slash
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path=real_dir)
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path=str(real_map) + "/")

    # FIFO rejected without blocking thanks to O_NONBLOCK + S_ISREG
    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "map.fifo"
        os.mkfifo(fifo_path)
        start = time.monotonic()
        with pytest.raises(sm.SiteMapError):
            sm.load_site_map(site_dir=site, product_root=product, map_path=fifo_path)
        assert time.monotonic() - start < 1.0


def test_read_bounded_size_cap_fstat_read_and_utf8(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site, product = _make_site(tmp_path)
    exact = tmp_path / "exact.yml"
    prefix = b"contract_version: 1\n# "
    exact.write_bytes(prefix + b"x" * (sm.MAX_SITE_MAP_BYTES - len(prefix)))
    loaded = sm.load_site_map(site_dir=site, product_root=product, map_path=exact)
    assert loaded.source == exact.resolve()

    oversize = tmp_path / "oversize.yml"
    oversize.write_bytes(prefix + b"x" * (sm.MAX_SITE_MAP_BYTES + 1 - len(prefix)))
    with pytest.raises(sm.SiteMapError, match="maximum size"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=oversize)

    # Simulate stale/lying fstat st_size while read() yields cap + 1 bytes
    real_fstat = os.fstat

    def _fake_fstat(fd: int) -> Any:
        st = real_fstat(fd)
        if stat.S_ISREG(st.st_mode):
            return SimpleNamespace(st_mode=st.st_mode, st_size=10, st_uid=st.st_uid)
        return st

    monkeypatch.setattr(os, "fstat", _fake_fstat)
    with pytest.raises(sm.SiteMapError, match="maximum size"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=oversize)
    monkeypatch.setattr(os, "fstat", real_fstat)

    bad_utf8 = tmp_path / "bad_utf8.yml"
    bad_utf8.write_bytes(b"contract_version: 1\n# \xff\xfe\n")
    with pytest.raises(sm.SiteMapError, match="UTF-8"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=bad_utf8)

    surrogate_utf8 = tmp_path / "surrogate.yml"
    surrogate_utf8.write_bytes(b"contract_version: 1\n# \xed\xa0\x80\n")
    with pytest.raises(sm.SiteMapError, match="UTF-8"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=surrogate_utf8)


@pytest.mark.parametrize(
    ("platform", "target", "link_uid", "priv_uid", "part_uid", "priv_mode", "part_mode", "should_pass"),
    [
        ("darwin", "private/var", 0, 0, 0, 0o755, 0o755, True),
        ("darwin", "/private/var", 0, 0, 0, 0o755, 0o755, True),
        ("darwin", "private/var", 0, 0, 0, 0o755, 0o1777, True),
        ("darwin", "private/var", 0, 0, 0, 0o1777, 0o755, True),
        ("darwin", "private/var", 0, 0, 0, 0o777, 0o755, False),
        ("darwin", "private/var", 0, 0, 0, 0o775, 0o755, False),
        ("darwin", "private/var", 0, 0, 0, 0o755, 0o777, False),
        ("darwin", "private/var", 0, 0, 0, 0o755, 0o775, False),
        ("darwin", "private/var", 501, 0, 0, 0o755, 0o755, False),
        ("darwin", "evil/var", 0, 0, 0, 0o755, 0o755, False),
        ("darwin", "private/var", 0, 501, 0, 0o755, 0o755, False),
        ("darwin", "private/var", 0, 0, 501, 0o755, 0o755, False),
        ("linux", "private/var", 0, 0, 0, 0o755, 0o755, False),
    ],
)
def test_macos_private_root_alias_guard(
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    target: str,
    link_uid: int,
    priv_uid: int,
    part_uid: int,
    priv_mode: int,
    part_mode: int,
    should_pass: bool,
) -> None:
    real_fstat = os.fstat
    real_close = os.close
    fds: dict[int, str] = {}
    closed: list[int] = []
    next_fd = 100
    payload = b"contract_version: 1\n"
    read_done = False

    def _alloc(tag: str) -> int:
        nonlocal next_fd
        fd = next_fd
        next_fd += 1
        fds[fd] = tag
        return fd

    def _fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
        parent = fds.get(dir_fd, "") if dir_fd is not None else ""
        if path == "/":
            return _alloc("/")
        if parent == "/" and path == "var":
            raise OSError(errno.ELOOP, "loop")
        if parent == "/" and path == "private":
            return _alloc("private")
        if parent == "private" and path == "var":
            return _alloc("private/var")
        if parent == "private/var" and path == "site-map.yml":
            return _alloc("leaf")
        raise AssertionError(f"unexpected os.open({path!r}, dir_fd={parent!r})")

    def _fake_lstat(path: str, dir_fd: int | None = None) -> Any:
        assert path == "var"
        return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=link_uid)

    def _fake_readlink(path: str, dir_fd: int | None = None) -> str:
        assert path == "var"
        return target

    def _fake_fstat(fd: int) -> Any:
        if fd not in fds:
            return real_fstat(fd)
        tag = fds[fd]
        if tag == "/":
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_size=0)
        if tag == "private":
            return SimpleNamespace(st_mode=stat.S_IFDIR | priv_mode, st_uid=priv_uid, st_size=0)
        if tag == "private/var":
            return SimpleNamespace(st_mode=stat.S_IFDIR | part_mode, st_uid=part_uid, st_size=0)
        if tag == "leaf":
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_size=len(payload))
        raise AssertionError(tag)

    def _fake_read(fd: int, size: int) -> bytes:
        nonlocal read_done
        assert fds[fd] == "leaf"
        if read_done:
            return b""
        read_done = True
        return payload

    def _fake_close(fd: int) -> None:
        if fd not in fds:
            real_close(fd)
            return
        closed.append(fd)

    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(os, "open", _fake_open)
    monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(os, "readlink", _fake_readlink)
    monkeypatch.setattr(os, "fstat", _fake_fstat)
    monkeypatch.setattr(os, "read", _fake_read)
    monkeypatch.setattr(os, "close", _fake_close)

    if should_pass:
        result = sm._read_bounded_regular_file(Path("/var/site-map.yml"), missing_ok=False)
        assert result == (payload.decode("utf-8"), Path("/private/var/site-map.yml"))
    else:
        with pytest.raises(sm.SiteMapError):
            sm._read_bounded_regular_file(Path("/var/site-map.yml"), missing_ok=False)
    assert set(fds) == set(closed)


# --- strict YAML loader ----------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "contract_version: 1\ncontract_version: 1\n",
        "contract_version: 1\npaths:\n  inventory: a.yml\n  inventory: b.yml\n",
        "contract_version: 1\n1: a\ntrue: b\n",
        "contract_version: 1\n1: a\n1.0: b\n",
        "contract_version: 1\n[a, b]: 1\n",
        "contract_version: 1\n{a: 1}: 2\n",
        "a: &a\n  contract_version: 1\n<<: *a\n",
        "a: &a [*a]\n",
        "contract_version: .nan\n",
        "contract_version: .inf\n",
        "contract_version: -.inf\n",
        "contract_version: 1e309\n",
        "contract_version: 1\npaths:\n  inventory: " + "9" * 4301 + "\n",
        "contract_version: 1\npaths:\n  inventory: 0x" + "f" * 4000 + "\n",
        "contract_version: 1\npaths:\n  inventory: 0b" + "1" * 14285 + "\n",
        "contract_version: 1\npaths:\n  inventory: 0o" + "7" * 5000 + "\n",
        "contract_version: 1\npaths:\n  inventory: " + "0" * 15001 + "\n",
        'contract_version: 1\npaths:\n  inventory: "\\uD800"\n',
        "contract_version: 1\n---\ncontract_version: 1\n",
        "!!python/object:os.system ['id']\n",
        "- not-a-mapping\n",
        "contract_version: true\n",
        "contract_version: 1.0\n",
        "contract_version: '1'\n",
        "contract_version: 2\n",
        "",
    ],
)
def test_strict_yaml_rejects_malformed_and_dangerous_documents(tmp_path: Path, body: str) -> None:
    site, product = _make_site(tmp_path)
    map_file = tmp_path / "bad.yml"
    map_file.write_text(body, encoding="utf-8")
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path=map_file)


def test_strict_yaml_rejects_bombs_depth_and_node_caps(tmp_path: Path) -> None:
    site, product = _make_site(tmp_path)

    # Billion-laughs exponential alias DAG
    lines = ["a0: &a0 [x, x]"]
    for idx in range(1, 20):
        lines.append(f"a{idx}: &a{idx} [*a{idx - 1}, *a{idx - 1}]")
    bomb = tmp_path / "bomb.yml"
    bomb.write_text("\n".join(lines) + "\n", encoding="utf-8")
    t0 = time.perf_counter()
    with pytest.raises(sm.SiteMapError):
        sm.load_site_map(site_dir=site, product_root=product, map_path=bomb)
    assert time.perf_counter() - t0 < 0.1

    # Excessive alias count
    aliases = "seed: &s x\nitems: [" + ", ".join(["*s"] * (sm.MAX_YAML_ALIASES + 5)) + "]\n"
    alias_file = tmp_path / "aliases.yml"
    alias_file.write_text(aliases, encoding="utf-8")
    with pytest.raises(sm.SiteMapError, match="alias"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=alias_file)

    # Excessive raw node count
    many_nodes = "items: [" + ", ".join(["1"] * (sm.MAX_YAML_NODES + 5)) + "]\n"
    node_file = tmp_path / "nodes.yml"
    node_file.write_text(many_nodes, encoding="utf-8")
    with pytest.raises(sm.SiteMapError, match="node count"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=node_file)

    # Excessive literal nesting depth
    deep_file = tmp_path / "deep.yml"
    deep_file.write_text("[" * 80 + "1" + "]" * 80 + "\n", encoding="utf-8")
    with pytest.raises(sm.SiteMapError, match="depth"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=deep_file)

    # Excessive alias chain depth
    chain = ["c0: &c0 [x]"]
    for idx in range(1, 70):
        chain.append(f"c{idx}: &c{idx} [*c{idx - 1}]")
    chain_file = tmp_path / "chain.yml"
    chain_file.write_text("\n".join(chain) + "\n", encoding="utf-8")
    with pytest.raises(sm.SiteMapError, match="depth"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=chain_file)


@pytest.mark.parametrize(
    "body",
    [
        "contract_version: 1\n\x00\n",
        "contract_version: 1\n\x07\n",
        "contract_version: 1\n\x1b\n",
    ],
)
def test_strict_yaml_wraps_loader_init_reader_error(tmp_path: Path, body: str) -> None:
    site, product = _make_site(tmp_path)
    map_file = tmp_path / "bad_char.yml"
    map_file.write_text(body, encoding="utf-8")
    with pytest.raises(sm.SiteMapError, match="cannot parse site map") as excinfo:
        sm.load_site_map(site_dir=site, product_root=product, map_path=map_file)
    assert isinstance(excinfo.value.__cause__, yaml.reader.ReaderError)


# --- unknown keys, paths, serverapps, is_physically_within -----------------


def test_unknown_keys_and_parse_serverapps_strict_checks(tmp_path: Path) -> None:
    site, product = _make_site(tmp_path)
    site_r = site.resolve()
    prod_r = product.resolve()

    with pytest.raises(sm.SiteMapError, match="strings"):
        sm._unknown_keys({123: "v"}, sm.ALLOWED_TOP_LEVEL_KEYS, "top-level")
    with pytest.raises(sm.SiteMapError, match="control"):
        sm._unknown_keys({"bad\x1bkey": "v"}, sm.ALLOWED_TOP_LEVEL_KEYS, "top-level")
    with pytest.raises(sm.SiteMapError, match="strings"):
        sm._unknown_keys({_StrSub("paths"): {}}, sm.ALLOWED_TOP_LEVEL_KEYS, "top-level")

    pw_val = "s3" + "cr3t" + "value"
    tok_val = "tok" + "123"
    tok_q = "tok" + "en=" + tok_val
    secret_url = _build_url("https", "example.com", user="alice", pass_part=pw_val, query=tok_q)
    with pytest.raises(sm.SiteMapError) as exc_info:
        sm._unknown_keys({secret_url: 1}, sm.ALLOWED_TOP_LEVEL_KEYS, "top-level")
    msg = str(exc_info.value)
    assert pw_val not in msg
    assert tok_val not in msg
    assert sm.REDACTED in msg

    with pytest.raises(sm.SiteMapError):
        sm._parse_serverapps("not-a-dict", site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._parse_serverapps({"caddy": "not-a-dict"}, site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError, match="ambiguous"):
        sm._parse_serverapps({"caddy": {"mode": True}}, site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._parse_serverapps({"caddy": {"mode": _StrSub("own")}}, site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._parse_serverapps({"caddy": {"mode": "own\n"}}, site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._parse_serverapps({"caddy": {"config": None}}, site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._parse_serverapps({"caddy": {"config": _StrSub("Caddyfile")}}, site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._parse_serverapps({"caddy": {"config": "Caddyfile\x00"}}, site_dir=site_r, product_root=prod_r)
    assert sm._parse_serverapps({"caddy": {"mode": False}}, site_dir=site_r, product_root=prod_r)["caddy"].mode == "off"


def test_resolve_paths_and_is_physically_within_contracts(tmp_path: Path) -> None:
    site, product = _make_site(tmp_path)
    site_r = site.resolve()
    prod_r = product.resolve()

    assert sm.is_physically_within(site_r / "missing" / "file.yml", site_r) is True
    assert sm.is_physically_within(site_r, tmp_path / "does-not-exist") is False
    dangling = site_r / "dangling"
    dangling.symlink_to(tmp_path / "missing-target")
    assert sm.is_physically_within(dangling, site_r) is True

    with pytest.raises(sm.SiteMapError):
        sm._resolve_contract_path(key="inventory", value=_StrSub("a.yml"), site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._resolve_contract_path(key="inventory", value="   ", site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._resolve_contract_path(key="inventory", value="a\x1b.yml", site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._resolve_contract_path(key="inventory", value="../outside.yml", site_dir=site_r, product_root=prod_r)
    with pytest.raises(sm.SiteMapError):
        sm._resolve_contract_path(
            key="inventory", value="generated/stayturgid/hosts.yml", site_dir=site_r, product_root=prod_r
        )
    with pytest.raises(sm.SiteMapError):
        sm._resolve_serverapp_path(
            app="caddy", key="config", value=str(prod_r / "Caddyfile"), site_dir=site_r, product_root=prod_r
        )


def test_collision_detected(tmp_path: Path) -> None:
    site, product = _make_site(tmp_path)
    map_file = tmp_path / "collide.yml"
    map_file.write_text(
        "contract_version: 1\npaths:\n  inventory: same.yml\n  registry_ports: ./same.yml\n",
        encoding="utf-8",
    )
    with pytest.raises(sm.SiteMapError, match="collision"):
        sm.load_site_map(site_dir=site, product_root=product, map_path=map_file)


# --- shared diag_redact delegation -----------------------------------------


def test_sanitize_error_text_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    from control.lib import diag_redact

    assert sm._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert sm.REDACTED == diag_redact.REDACTED

    calls: list[tuple[object, int | None, bool]] = []

    def _spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(sm, "_shared_sanitize_diagnostic", _spy)
    assert sm._sanitize_error_text("hello") == "delegated"
    assert str(sm.SiteMapError("world")) == "delegated"
    assert calls == [
        ("hello", sm.MAX_ERROR_MESSAGE_LEN, True),
        ("world", sm.MAX_ERROR_MESSAGE_LEN, True),
    ]


def test_site_map_error_redaction_coercion_and_bounds() -> None:
    from control.lib import diag_redact

    class _HostileStr:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert isinstance(str(sm.SiteMapError(_HostileStr())), str)
    assert str(sm.SiteMapError(b"bad\xffutf8")) == "bad\ufffdutf8"
    assert str(sm.SiteMapError(bytearray(b"line1\nline2"))) == "line1 line2"
    assert str(sm.SiteMapError(memoryview(b"mem\tview"))) == "mem view"

    long_err = str(sm.SiteMapError("x" * (sm.MAX_ERROR_MESSAGE_LEN + 500)))
    assert len(long_err) <= sm.MAX_ERROR_MESSAGE_LEN
    assert long_err.endswith("...")

    pw = _join("pass", "1111", "pass")
    val = _join("aaaa1111", "bbbb2222")
    pem_label = _join("RSA ", "PRI", "VATE KEY")
    pem_body = _join("aaaa", "1111", "bbbb")

    probes = [
        (_build_url("https", "example.com", user="usr", pass_part=pw, path="/ok", query=_join("tok", "en=", val)), pw),
        (_join("Auth", "orization: ", "Bear", "er ", val), val),
        (_join("tok", "en=", val), val),
        (_join("cu", "rl ", "-u ", "alice:", pw, " https://example.com"), pw),
        (_join("cu", "rl ", "--", "user ", "alice:", pw, " https://example.com"), pw),
        (_join("pre ", _build_pem(pem_label, pem_body), " post"), pem_body),
    ]
    for raw, needle in probes:
        dirty = _join("err\r\n", raw, "\x1b[31m\x1b]0;title\x07\u202e\u200b\ud800")
        out = str(sm.SiteMapError(dirty))
        assert needle not in out
        assert sm.REDACTED in out
        _assert_no_controls(out)
        assert "title" not in out
        assert out == diag_redact.sanitize_diagnostic(dirty, max_len=sm.MAX_ERROR_MESSAGE_LEN, single_line=True)
        assert str(sm.SiteMapError(out)) == out

    preserved = [
        "contract_version must be integer 1",
        "https://example.com/@alice/repo",
        "Unauthorized: bad",
        "git push -u origin main",
    ]
    for text in preserved:
        assert str(sm.SiteMapError(text)) == text
