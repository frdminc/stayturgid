"""Policy and recovery tests for the Mac-side FIRERPA monitor."""

from __future__ import annotations

import ast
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


def _numeric_constant(node: ast.expr) -> float | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    return None


def _call_timeout(call: ast.Call, default: float) -> float:
    for kw in call.keywords:
        if kw.arg == "timeout":
            explicit = _numeric_constant(kw.value)
            if explicit is not None:
                return explicit
    return default


def _param_default_float(func: ast.FunctionDef, param_name: str) -> float | None:
    positional = list(func.args.posonlyargs) + list(func.args.args)
    defaults = func.args.defaults
    offset = len(positional) - len(defaults)
    for idx, arg in enumerate(positional):
        if arg.arg == param_name and idx >= offset:
            return _numeric_constant(defaults[idx - offset])
    for arg, default in zip(func.args.kwonlyargs, func.args.kw_defaults):
        if arg.arg == param_name and default is not None:
            return _numeric_constant(default)
    return None


def _is_self_attr(node: ast.expr, attr: str) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
        and node.attr == attr
    )


def _collect_direct_nodes(stmts: list[ast.stmt]) -> list[ast.AST]:
    """Collect AST nodes in a function body without entering nested scopes."""
    nodes: list[ast.AST] = []
    stack: list[ast.AST] = list(stmts)
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        nodes.append(current)
        stack.extend(ast.iter_child_nodes(current))
    return nodes


def _class_methods(tree: ast.Module, class_name: str) -> dict[str, ast.FunctionDef]:
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return {stmt.name: stmt for stmt in node.body if isinstance(stmt, ast.FunctionDef)}
    raise AssertionError(f"Could not find class {class_name} in firerpa_lifecycle.py")


def _parse_firerpa_lifecycle_start_budget(path: Path) -> dict[str, float]:
    """Compute sequential `start` worst-case timeout budget per phase via AST."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    default_timeout: float | None = None
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "--timeout"
        ):
            for kw in node.keywords:
                if kw.arg == "default":
                    default_timeout = _numeric_constant(kw.value)
    assert default_timeout is not None, "Could not find --timeout default in firerpa_lifecycle.py"

    transport_methods = _class_methods(tree, "ShellTransport")
    transport_run_timeout = _param_default_float(transport_methods["run"], "timeout")
    assert transport_run_timeout is not None, "Could not find ShellTransport.run default timeout"

    methods = _class_methods(tree, "FirerpaLifecycle")
    run_default_timeout = _param_default_float(methods["_run"], "timeout")
    assert run_default_timeout is not None, "Could not find FirerpaLifecycle._run default timeout"

    def helper_cost(method_name: str) -> float:
        total = 0.0
        for node in _collect_direct_nodes(methods[method_name].body):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if _is_self_attr(node.func, "_run"):
                total += _call_timeout(node, run_default_timeout)
            elif node.func.attr == "run" and _is_self_attr(node.func.value, "transport"):
                total += _call_timeout(node, transport_run_timeout)
        return total

    helper_names = ("active_driver", "_remote_sha256", "_copy_atomic", "_port_open", "driver_pids")
    helper_costs = {name: helper_cost(name) for name in helper_names}
    assert all(cost > 0 for cost in helper_costs.values()), f"Expected positive helper costs, got {helper_costs}"

    phase_methods = {
        "validate": "validate",
        "prechecks": "start",
        "launch": "_launch_signed_server",
        "activate": "_activate_coexistence_driver",
    }
    phase_budgets: dict[str, float] = {}
    active_driver_charged = False
    wait_for_count = 0

    for phase, method_name in phase_methods.items():
        budget = 0.0
        for node in _collect_direct_nodes(methods[method_name].body):
            if isinstance(node, ast.Attribute) and _is_self_attr(node, "active_driver"):
                if not active_driver_charged:
                    budget += helper_costs["active_driver"]
                    active_driver_charged = True
                continue
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name) and node.func.id == "_wait_for":
                budget += default_timeout
                wait_for_count += 1
            elif isinstance(node.func, ast.Attribute) and _is_self_attr(node.func, "_run"):
                budget += _call_timeout(node, run_default_timeout)
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "run"
                and _is_self_attr(node.func.value, "transport")
            ):
                budget += _call_timeout(node, transport_run_timeout)
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "self"
                and node.func.attr in helper_costs
            ):
                budget += helper_costs[node.func.attr]
        phase_budgets[phase] = budget

    assert wait_for_count >= 1, "Could not find _wait_for calls in firerpa_lifecycle.py"
    return phase_budgets


def test_firerpa_lifecycle_timeout_exceeds_sequential_start_budget() -> None:
    phase_budgets = _parse_firerpa_lifecycle_start_budget(monitor.LIFECYCLE)
    assert all(budget > 0 for budget in phase_budgets.values()), phase_budgets
    assert monitor.FIRERPA_LIFECYCLE_TIMEOUT_SECONDS > sum(phase_budgets.values()), phase_budgets
