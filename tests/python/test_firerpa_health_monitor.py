"""Policy and recovery tests for the Mac-side FIRERPA monitor."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import firerpa_health_monitor as monitor
import pytest


def test_recover_device_uses_canonical_lifecycle(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(argv, **_kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    target = monitor.FirerpaTarget(
        alias="fire-tablet",
        ip="100.64.0.8",
        recovery_mode=monitor.RECOVERY_MODE_CONTROL_NODE_ADB,
    )
    monkeypatch.setattr(monitor, "_recovery_adb_target", lambda _target: "100.64.0.8:5555")
    monkeypatch.setattr(monitor.subprocess, "run", fake_run)

    assert monitor.recover_device(target) == (True, "recovered")
    assert calls == [
        [
            monitor.sys.executable,
            str(monitor.LIFECYCLE),
            "start",
            "--adb-target",
            "100.64.0.8:5555",
            "--port=65000",
            "--certificate=/data/local/tmp/firerpa/server/lamda.pem",
        ]
    ]


def test_main_reports_known_incompatibility_and_recovers_opted_in_host(monkeypatch) -> None:
    logs: list[tuple[int, str]] = []
    checks = {"fire-tablet": 0}
    targets = [
        monitor.FirerpaTarget(alias="phone", ip="100.64.0.1"),
        monitor.FirerpaTarget(
            alias="preview-phone",
            ip="100.64.0.2",
            enabled=False,
            runtime_status="pending-incompatible-runtime",
        ),
        monitor.FirerpaTarget(
            alias="fire-tablet",
            ip="100.64.0.8",
            recovery_mode=monitor.RECOVERY_MODE_CONTROL_NODE_ADB,
        ),
    ]

    def fake_check(alias: str, _ip: str, _port: int):
        if alias == "fire-tablet":
            checks[alias] += 1
            if checks[alias] == 1:
                return {"firerpa": "unreachable"}
        return {"firerpa": "10.9", "sshd": "up", "shizuku": "up"}

    monkeypatch.setattr(monitor, "get_fleet", lambda: targets)
    monkeypatch.setattr(monitor, "Device", object())
    monkeypatch.setattr(monitor, "check_device", fake_check)
    monkeypatch.setattr(monitor, "recover_device", lambda _target: (True, "recovered"))
    monkeypatch.setattr(monitor.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(monitor, "trim_log", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        monitor,
        "log",
        lambda _name, level, message, **_kwargs: logs.append((level, message)),
    )

    assert monitor.main() == 0
    assert checks["fire-tablet"] == 2
    assert any("firerpa=pending-incompatible-runtime" in message for _, message in logs)
    assert any("fire-tablet" in message and "recovery=recovered" in message for _, message in logs)


def test_main_fails_when_control_node_recovery_fails(monkeypatch) -> None:
    target = monitor.FirerpaTarget(
        alias="fire-tablet",
        ip="100.64.0.8",
        recovery_mode=monitor.RECOVERY_MODE_CONTROL_NODE_ADB,
    )
    logs: list[str] = []
    monkeypatch.setattr(monitor, "get_fleet", lambda: [target])
    monkeypatch.setattr(monitor, "Device", object())
    monkeypatch.setattr(monitor, "check_device", lambda *_args: {"firerpa": "unreachable"})
    monkeypatch.setattr(monitor, "recover_device", lambda _target: (False, "adb-unreachable"))
    monkeypatch.setattr(monitor, "trim_log", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        monitor,
        "log",
        lambda _name, _level, message, **_kwargs: logs.append(message),
    )

    assert monitor.main() == 1
    assert "recovery=adb-unreachable" in logs[-1]
    assert "issues=firerpa_down,recovery_failed" in logs[-1]


def test_recover_device_passes_firerpa_lifecycle_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], object]] = []

    def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((argv, kwargs.get("timeout")))
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    target = monitor.FirerpaTarget(
        alias="fire-tablet",
        ip="100.64.0.8",
        recovery_mode=monitor.RECOVERY_MODE_CONTROL_NODE_ADB,
    )
    monkeypatch.setattr(monitor, "_recovery_adb_target", lambda _target: "100.64.0.8:5555")
    monkeypatch.setattr(monitor.subprocess, "run", fake_run)

    assert monitor.recover_device(target) == (True, "recovered")
    assert len(calls) == 1
    assert calls[0][0][:3] == [monitor.sys.executable, str(monitor.LIFECYCLE), "start"]
    assert calls[0][1] == monitor.FIRERPA_LIFECYCLE_TIMEOUT_SECONDS


def _const_number(node: ast.AST) -> float | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    return None


def _is_self_attr(node: ast.AST, attr: str) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
        and node.attr == attr
    )


def _func_default_timeout(fn: ast.FunctionDef) -> float:
    positional = list(fn.args.posonlyargs) + list(fn.args.args)
    pos_defaults = [None] * (len(positional) - len(fn.args.defaults)) + list(fn.args.defaults)
    for arg, default in zip(positional, pos_defaults, strict=True):
        if arg.arg == "timeout" and default is not None:
            value = _const_number(default)
            assert value is not None, f"Non-constant timeout default in {fn.name}"
            return value
    for arg, default in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True):
        if arg.arg == "timeout" and default is not None:
            value = _const_number(default)
            assert value is not None, f"Non-constant timeout default in {fn.name}"
            return value
    raise AssertionError(f"Could not find timeout default in {fn.name}")


def _timeout_arg(call: ast.Call, default: float) -> float:
    for kw in call.keywords:
        if kw.arg == "timeout":
            value = _const_number(kw.value)
            assert value is not None, f"Non-constant timeout kwarg in call at line {call.lineno}"
            return value
    if len(call.args) >= 2:
        value = _const_number(call.args[1])
        assert value is not None, f"Non-constant timeout positional arg in call at line {call.lineno}"
        return value
    return default


def _iter_direct_nodes(root: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes in root's body without descending into nested defs/classes/lambdas."""
    stack: list[ast.AST] = list(ast.iter_child_nodes(root))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _check_active_driver_caching(methods: dict[str, ast.FunctionDef], run_default: float) -> float:
    init_fn = methods["__init__"]
    init_none = False
    for node in ast.walk(init_fn):
        if (
            isinstance(node, ast.AnnAssign)
            and _is_self_attr(node.target, "_active_driver")
            and isinstance(node.value, ast.Constant)
            and node.value.value is None
        ) or (
            isinstance(node, ast.Assign)
            and any(_is_self_attr(target, "_active_driver") for target in node.targets)
            and isinstance(node.value, ast.Constant)
            and node.value.value is None
        ):
            init_none = True
    assert init_none, "FirerpaLifecycle.__init__ must initialize self._active_driver = None"

    prop_fn = methods["active_driver"]
    assert any(isinstance(dec, ast.Name) and dec.id == "property" for dec in prop_fn.decorator_list), (
        "active_driver must remain a @property"
    )

    guard_blocks = [
        stmt
        for stmt in prop_fn.body
        if isinstance(stmt, ast.If)
        and isinstance(stmt.test, ast.Compare)
        and _is_self_attr(stmt.test.left, "_active_driver")
        and len(stmt.test.ops) == 1
        and isinstance(stmt.test.ops[0], ast.Is)
        and len(stmt.test.comparators) == 1
        and isinstance(stmt.test.comparators[0], ast.Constant)
        and stmt.test.comparators[0].value is None
    ]
    assert len(guard_blocks) == 1, "active_driver must guard discovery with 'if self._active_driver is None:'"
    guard = guard_blocks[0]

    assigned_in_guard = any(
        _is_self_attr(node, "_active_driver") and isinstance(node.ctx, ast.Store)
        for stmt in guard.body
        for node in ast.walk(stmt)
        if isinstance(node, ast.Attribute)
    )
    assert assigned_in_guard, "active_driver must cache its result on self._active_driver"

    for name, fn in methods.items():
        if name in ("__init__", "active_driver"):
            continue
        for node in ast.walk(fn):
            if (
                isinstance(node, ast.Attribute)
                and _is_self_attr(node, "_active_driver")
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ):
                raise AssertionError(f"{name}() mutates cached self._active_driver")

    outside_stmts = [stmt for stmt in prop_fn.body if stmt is not guard] + list(guard.orelse)
    for stmt in outside_stmts:
        for node in ast.walk(stmt):
            if (
                isinstance(node, ast.Attribute)
                and _is_self_attr(node, "_active_driver")
                and isinstance(node.ctx, (ast.Store, ast.Del))
            ):
                raise AssertionError("active_driver() mutates cached self._active_driver outside the cache guard")
            if isinstance(node, ast.Call) and (
                _is_self_attr(node.func, "_run") or (isinstance(node.func, ast.Attribute) and node.func.attr == "run")
            ):
                raise AssertionError("active_driver must not run shell commands outside the cache guard")

    timeout = 0.0
    for stmt in guard.body:
        for node in _iter_direct_nodes(stmt):
            if isinstance(node, ast.Call) and _is_self_attr(node.func, "_run"):
                timeout += _timeout_arg(node, run_default)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run":
                raise AssertionError("Unexpected .run() call inside active_driver")
    assert timeout > 0.0, "Expected self._run() call inside active_driver cache guard"
    return timeout


def _parse_firerpa_lifecycle_start_budget(path: Path) -> dict[str, float]:
    """Compute sequential `start` worst-case timeout budget per phase via AST."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    timeout_add_args = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "add_argument"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "--timeout"
    ]
    assert len(timeout_add_args) == 1, f"Expected one --timeout add_argument call, found {len(timeout_add_args)}"
    default_timeouts: list[float] = []
    for kw in timeout_add_args[0].keywords:
        if kw.arg == "default":
            value = _const_number(kw.value)
            assert value is not None, "Non-constant --timeout default in firerpa_lifecycle.py"
            default_timeouts.append(value)
    assert len(default_timeouts) == 1, f"Expected one --timeout default, found {default_timeouts}"
    wait_default = default_timeouts[0]

    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    assert "ShellTransport" in classes, "Could not find ShellTransport in firerpa_lifecycle.py"
    assert "FirerpaLifecycle" in classes, "Could not find FirerpaLifecycle in firerpa_lifecycle.py"

    transport_methods = {
        node.name: node for node in classes["ShellTransport"].body if isinstance(node, ast.FunctionDef)
    }
    assert "run" in transport_methods, "Could not find ShellTransport.run in firerpa_lifecycle.py"
    methods = {node.name: node for node in classes["FirerpaLifecycle"].body if isinstance(node, ast.FunctionDef)}
    for required in (
        "__init__",
        "_run",
        "active_driver",
        "_remote_sha256",
        "_copy_atomic",
        "_port_open",
        "driver_pids",
        "validate",
        "_launch_signed_server",
        "_activate_coexistence_driver",
        "start",
    ):
        assert required in methods, f"Could not find FirerpaLifecycle.{required} in firerpa_lifecycle.py"

    transport_run_default = _func_default_timeout(transport_methods["run"])
    run_default = _func_default_timeout(methods["_run"])
    active_driver_timeout = _check_active_driver_caching(methods, run_default)

    def _sum_helper(name: str, *, callee: str, default: float) -> float:
        total = 0.0
        for node in _iter_direct_nodes(methods[name]):
            if isinstance(node, ast.Call):
                if callee == "_run" and _is_self_attr(node.func, "_run"):
                    total += _timeout_arg(node, default)
                elif callee == "transport.run" and isinstance(node.func, ast.Attribute) and node.func.attr == "run":
                    total += _timeout_arg(node, default)
        assert total > 0.0, f"Could not find {callee} timeout in FirerpaLifecycle.{name}"
        return total

    helper_timeouts: dict[str, float] = {
        "_remote_sha256": _sum_helper("_remote_sha256", callee="_run", default=run_default),
        "_copy_atomic": _sum_helper("_copy_atomic", callee="_run", default=run_default),
        "_port_open": _sum_helper("_port_open", callee="transport.run", default=transport_run_default),
        "driver_pids": _sum_helper("driver_pids", callee="transport.run", default=transport_run_default),
    }

    def _sum_phase(
        name: str,
        *,
        delegated: set[str] | None = None,
        count_active_driver: bool = False,
    ) -> float:
        fn = methods[name]
        skip = delegated or set()
        total = 0.0
        active_driver_counted = False

        # Ensure nested helper functions (e.g. _wait_for predicates) do not hide extra
        # wait phases or shell command wrappers outside the accounted _wait_for budget.
        for node in ast.walk(fn):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and node is not fn:
                nested_name = "<lambda>" if isinstance(node, ast.Lambda) else node.name
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Call):
                        if isinstance(inner.func, ast.Name) and inner.func.id == "_wait_for":
                            raise AssertionError(f"Unexpected nested _wait_for in {name}.{nested_name}")
                        if isinstance(inner.func, ast.Attribute) and (
                            inner.func.attr == "run"
                            or _is_self_attr(inner.func, "_run")
                            or _is_self_attr(inner.func, "_copy_atomic")
                            or _is_self_attr(inner.func, "_remote_sha256")
                        ):
                            raise AssertionError(f"Unexpected nested command call in {name}.{nested_name}")

        for node in _iter_direct_nodes(fn):
            if count_active_driver and not active_driver_counted and _is_self_attr(node, "active_driver"):
                total += active_driver_timeout
                active_driver_counted = True
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name) and node.func.id == "_wait_for":
                wait_expr: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
                for kw in node.keywords:
                    if kw.arg == "timeout":
                        wait_expr = kw.value
                assert wait_expr is not None, f"Missing timeout argument in _wait_for call in {name}"
                if _is_self_attr(wait_expr, "timeout"):
                    total += wait_default
                else:
                    wait_value = _const_number(wait_expr)
                    assert wait_value is not None, f"Non-constant _wait_for timeout in {name}"
                    total += wait_value
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "run":
                total += _timeout_arg(node, transport_run_default)
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "self"
            ):
                attr = node.func.attr
                if attr in skip:
                    continue
                if attr == "_run":
                    total += _timeout_arg(node, run_default)
                elif attr in helper_timeouts:
                    total += helper_timeouts[attr]
                else:
                    raise AssertionError(f"Unexpected self.{attr}() call in {name}")

        if count_active_driver:
            assert active_driver_counted, f"Expected self.active_driver access in {name}"
        return total

    start_stmts = [
        stmt
        for stmt in methods["start"].body
        if not (
            isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)
        )
    ]
    assert start_stmts, "start() body is empty"
    start_first_stmt = start_stmts[0]
    assert (
        isinstance(start_first_stmt, ast.Expr)
        and isinstance(start_first_stmt.value, ast.Call)
        and _is_self_attr(start_first_stmt.value.func, "validate")
    ), "start() must call self.validate() first so active_driver is cached before pre-checks"

    delegated_phases = {"validate", "_launch_signed_server", "_activate_coexistence_driver"}
    return {
        "validate": _sum_phase("validate", count_active_driver=True),
        "prechecks": _sum_phase("start", delegated=delegated_phases),
        "launch": _sum_phase("_launch_signed_server"),
        "activate": _sum_phase("_activate_coexistence_driver"),
    }


def test_firerpa_lifecycle_timeout_exceeds_sequential_start_budget() -> None:
    phase_budgets = _parse_firerpa_lifecycle_start_budget(monitor.LIFECYCLE)
    assert phase_budgets == {
        "validate": 60.0,
        "prechecks": 35.0,
        "launch": 57.0,
        "activate": 150.0,
    }
    declared_budget = sum(phase_budgets.values())
    assert declared_budget == 302.0
    assert monitor.FIRERPA_LIFECYCLE_TIMEOUT_SECONDS > declared_budget, phase_budgets
