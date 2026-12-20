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
    pw: str = "",
    path: str = "",
    query: str = "",
    frag: str = "",
) -> str:
    auth = ""
    if user or pw:
        auth = user + ":" + pw + "@"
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
    ("target", "link_uid", "priv_uid", "part_uid", "should_pass"),
    [
        ("private/var", 0, 0, 0, True),
        ("/private/var", 0, 0, 0, True),
        ("private/var", 501, 0, 0, False),
        ("evil/var", 0, 0, 0, False),
        ("private/var", 0, 501, 0, False),
        ("private/var", 0, 0, 501, False),
    ],
)
def test_macos_private_root_alias_guard(
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    link_uid: int,
    priv_uid: int,
    part_uid: int,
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
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=priv_uid, st_size=0)
        if tag == "private/var":
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=part_uid, st_size=0)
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

    secret_url = _build_url("https", "example.com", user="alice", pw="s3cr3tvalue", query="token=tok123")
    with pytest.raises(sm.SiteMapError) as exc_info:
        sm._unknown_keys({secret_url: 1}, sm.ALLOWED_TOP_LEVEL_KEYS, "top-level")
    msg = str(exc_info.value)
    assert "s3cr3tvalue" not in msg
    assert "tok123" not in msg
    assert "<redacted>" in msg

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


# --- O(N) SiteMapError sanitizer -------------------------------------------


def test_sanitizer_url_credentials_queries_fragments_and_encodings() -> None:
    # Basic + comma/semicolon in password + slash-only pw + @ with /
    u_pw_punct = _build_url("https", "example.com", user="usr", pw="p,w;1", path="/ok", query="k=v1", frag="f1")
    out = str(sm.SiteMapError(u_pw_punct))
    assert "usr" not in out and "p,w;1" not in out and "v1" not in out and "f1" not in out
    assert "example.com/ok?<redacted>#<redacted>" in out

    # Comma- and semicolon-separated URLs
    u1 = _build_url("https", "a.example.com", user="u1", pw="secret1")
    u2 = _build_url("https", "b.example.org", user="u2", pw="secret2")
    u3 = _build_url("https", "c.example.net", user="u3", pw="secret3")
    out_multi = str(sm.SiteMapError(f"{u1},{u2};{u3}"))
    for leaked in ("u1", "secret1", "u2", "secret2", "u3", "secret3"):
        assert leaked not in out_multi
    assert out_multi.count("<redacted>@") == 3

    # Slash-only pw and @ with /
    u_slash = _build_url("https", "example.com", user="usr", pw="/", path="/p")
    u_dbl_slash = _build_url("https", "example.com", user="usr", pw="//", path="/p")
    u_at_slash = _build_url("https", "example.com", user="usr", pw="p/w", path="/p")
    for sample in (u_slash, u_dbl_slash, u_at_slash):
        scrubbed = str(sm.SiteMapError(sample))
        assert "usr" not in scrubbed and "p/w" not in scrubbed
        assert "<redacted>@example.com/p" in scrubbed

    # Dotted / leading-zero / port-0 host with creds + query
    u_port0 = _build_url("https", "0177.0.0.1:0", user="root", pw="pwzero", path="/x", query="t=zz")
    out_port0 = str(sm.SiteMapError(u_port0))
    assert "root" not in out_port0 and "pwzero" not in out_port0 and "zz" not in out_port0
    assert "0177.0.0.1:0/x?<redacted>" in out_port0

    # Nested and go_ URLs
    nested = _build_url("go_https", "example.com", user="gu", pw="gpw", path="/cb", query="next=" + u2)
    out_nested = str(sm.SiteMapError(nested))
    assert "gu" not in out_nested and "gpw" not in out_nested and "secret2" not in out_nested
    assert out_nested == "go_https://<redacted>@example.com/cb?<redacted>"

    # Semicolon matrix parameter in path
    u_semi = _build_url("https", "example.com", path="/app;jsessionid=SESSSECRET")
    out_semi = str(sm.SiteMapError(u_semi))
    assert "SESSSECRET" not in out_semi and out_semi == "https://example.com/app;<redacted>"

    # Percent-encoded nested URL (single- and double-encoded) in non-secret query value
    enc1 = "next=https%3A%2F%2Fusr%3As3cr1%40example.com%2Fcb%3Ftok%3Dabc"
    enc2 = "next=https%253A%252F%252Fusr%253As3cr2%2540example.com%252Fcb%253Ftok%253Ddef"
    out_enc1 = str(sm.SiteMapError(enc1))
    out_enc2 = str(sm.SiteMapError(enc2))
    assert "s3cr1" not in out_enc1 and "abc" not in out_enc1 and "next=<redacted>" == out_enc1
    assert "s3cr2" not in out_enc2 and "def" not in out_enc2 and "next=<redacted>" == out_enc2

    # Bare #id_token= without :// and percent-encoded variant
    out_frag = str(sm.SiteMapError("cb#id_token=MYJWT123.sig"))
    assert "MYJWT123" not in out_frag and out_frag == "cb#<redacted>"
    out_frag_enc = str(sm.SiteMapError("cb%23id_token%3DMYJWT456"))
    assert "MYJWT456" not in out_frag_enc and out_frag_enc == "<redacted>"


def test_sanitizer_auth_headers_pem_and_ansi() -> None:
    tok = "eyJ" + "abc" + ".def"
    cases = [
        ("Authorization: Bearer " + tok, tok),
        ("Authorization: Basic " + "dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("Authorization: CustomScheme " + "mysecret", "mysecret"),
        ("Authorization: " + "xyz", "xyz"),
        ("Proxy-Authorization: Bearer " + tok, tok),
        ("Proxy-Authorization: " + "abc", "abc"),
        ('Authorization: Digest username="alice", response="deadbeef"', "deadbeef"),
        ('Authorization: Bearer "quotedsecret"', "quotedsecret"),
        ("{'Authorization': 'Bearer " + tok + "'}", tok),
    ]
    for raw, secret in cases:
        scrubbed = str(sm.SiteMapError(raw))
        assert secret not in scrubbed, (raw, scrubbed)
        assert "<redacted>" in scrubbed, (raw, scrubbed)
    assert "Unauthorized: bad" == str(sm.SiteMapError("Unauthorized: bad"))

    pem_full = "before " + _build_pem("RSA PRIVATE KEY", "LINE1\nLINE2") + " after"
    out_pem = str(sm.SiteMapError(pem_full))
    assert "LINE1" not in out_pem and "LINE2" not in out_pem
    assert "[REDACTED PEM]" in out_pem and "before" in out_pem and "after" in out_pem

    pem_trunc = "pre " + _build_pem("PRIVATE KEY", "TRUNCSECRET\nMORE", closed=False)
    out_trunc = str(sm.SiteMapError(pem_trunc))
    assert "TRUNCSECRET" not in out_trunc and "MORE" not in out_trunc and "[REDACTED PEM]" in out_trunc

    # Header > 128 chars stays bounded without crashing
    long_hdr = "-" * 5 + "BEGIN " + "A" * 200 + "-" * 5 + " tail"
    out_long = str(sm.SiteMapError(long_hdr))
    assert "tail" in out_long

    # ANSI: 0x20..0x2E nF range (\x1b/def -> '/def'), CSI, multiline 7-bit & C1 OSC/DCS/SOS/PM/APC, C0/DEL/C1
    assert str(sm.SiteMapError("\x1b/def")) == "/def"
    ansi_samples = [
        "\x1b[31merr\x1b[0m",
        "\x9b31merr\x9b0m",
        "\x1b]0;line1\nline2\x07ok",
        "\x1b]0;line1\nline2\x1b\\ok",
        "\x9d0;line1\nline2\x9cok",
        "\x1bPdcs\nbody\x1b\\ok",
        "\x90dcs\nbody\x9cok",
        "\x1bXsos\nbody\x1b\\ok",
        "\x98sos\nbody\x9cok",
        "\x1b^pm\nbody\x1b\\ok",
        "\x9epm\nbody\x9cok",
        "\x1b_apc\nbody\x1b\\ok",
        "\x9fapc\nbody\x9cok",
        "a\x00b\x07c\x7fd\x85e\x9ff",
    ]
    for sample in ansi_samples:
        cleaned = str(sm.SiteMapError(sample))
        _assert_no_controls(cleaned)
        assert "line1" not in cleaned and "body" not in cleaned


def test_sanitizer_linear_time_benchmarks() -> None:
    payloads = [
        "a://" * 25_000,
        ("-" * 5 + "BEGIN ") * 10_000,
        "Authorization: " * 8_000,
        "\x1b[" * 40_000,
        "\x1b]0;" + "x" * 100_000,
        "%25" * 35_000,
        "https://" + "a" * 50_000 + "@example.com/" + "b" * 50_000,
    ]
    for payload in payloads:
        t0 = time.perf_counter()
        result = str(sm.SiteMapError(payload))
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"sanitizer took {elapsed:.3f}s on {payload[:32]!r}"
        _assert_no_controls(result)
