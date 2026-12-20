"""Parity and hygiene tests for docs/operations/firerpa-keepalive-ownership-audit.md."""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_DOC = REPO_ROOT / "docs/operations/firerpa-keepalive-ownership-audit.md"

REQUIRED_SECTIONS: tuple[str, ...] = (
    "## 1. Current keepalive implementations and verified code paths",
    "## 2. Failure modes of naive dual-supervision",
    "## 3. Options compared",
    "## 4. Recommendation and operator decisions required",
    "## 5. Handoff gates and synthetic test matrix",
)

PYTHON_SYMBOLS: dict[str, tuple[str, ...]] = {
    "device/termux/py/start_adb.py": (
        "BOOTLOOP_PID_FILE",
        "FIRERPA_DIR",
        "FIRERPA_PORT",
        "FIRERPA_CERTIFICATE",
        "FIRERPA_ROOT",
        "FIRERPA_LIFECYCLE",
        "RISH",
        "ADB_UNAUTHORISED",
        "_running_bootloop_pid",
        "_adb_connect",
        "_localhost_adb_state",
        "_shell_transport",
        "_shell_run",
        "_firerpa_alive",
        "_launch_firerpa_via_shell",
        "startup_firerpa",
        "daemon_loop",
        "_monitor_firerpa",
        "_rotate_logs",
        "main",
    ),
    "ansible_collections/stayturgid/firerpa/roles/firerpa/files/firerpa_lifecycle.py": (
        "SUPPORTED_DRIVERS",
        "DRIVER_ARCHIVE_FRAGMENT",
        "DRIVER_MAPPING_MARKERS",
        "LifecycleError",
        "ShellTransport",
        "_wait_for",
        "FirerpaLifecycle",
        "active_driver",
        "_remote_sha256",
        "_copy_atomic",
        "_port_open",
        "driver_pids",
        "validate",
        "_launch_signed_server",
        "_activate_coexistence_driver",
        "start",
        "_transport_from_args",
        "main",
    ),
    "ansible_collections/stayturgid/firerpa/roles/firerpa/files/firerpa_service_patch.py": (
        "DriverPatch",
        "SUPPORTED_DRIVERS",
    ),
    "control/bin/firerpa_heal.py": (
        "BOOTLAUNCH",
        "is_sshd_alive",
        "is_port_5555_alive",
        "is_shizuku_alive",
        "is_bootloop_alive",
        "restart_sshd",
        "restart_shizuku",
        "restart_bootloop",
        "heal_device",
    ),
    "control/bin/firerpa_health_monitor.py": (
        "LIFECYCLE",
        "RECOVERY_MODE_CONTROL_NODE_ADB",
        "RECOVERY_READY_ATTEMPTS",
        "RECOVERY_READY_INTERVAL_SECONDS",
        "check_device",
        "_adb_reachable",
        "_recovery_adb_target",
        "recover_device",
        "main",
    ),
    "control/bin/fleet_health_monitor.py": (
        "FIRERPA_HEAL_COOLDOWN_SEC",
        "_try_firerpa_heal_fallback",
    ),
    "control/lib/firerpa_auth.py": (
        "DEFAULT_CERTIFICATE",
        "certificate_path",
    ),
    "control/lib/firerpa_fleet.py": (
        "FirerpaTarget",
        "get_fleet",
    ),
    "device/termux/py/stayturgid_shell.py": (
        "adb_auth_marker",
        "_take_adb_auth_lock",
    ),
    "tests/python/test_firerpa_lifecycle.py": (
        "test_driver_pids_matches_android16_in_memory_dex_mapping",
        "test_driver_pids_parses_remote_process_list",
    ),
}

KOTLIN_AND_AIDL_SYMBOLS: dict[str, tuple[str, ...]] = {
    "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/HostService.kt": (
        "HostService",
        "onDestroy",
        "unbindUserService",
        "startBindWatchdog",
        "startHeartbeatLoop",
        "startPeerStartLoop",
        "callComonitor",
        "COMONTOR_INTERVAL_MS",
        "PING_INTERVAL_MS",
        "PEERSTART_INTERVAL_MS",
        "INITIAL_BIND_RETRY_MS",
        "BIND_PENDING_GRACE_MS",
        "UNBOUND_RETRY_MS",
        "REBIND_AFTER_DISCONNECT_MS",
    ),
    "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/ShizukuUserService.kt": (
        "ShizukuUserService",
        "destroy",
        "reapStaleUserServices",
        "ensureLogBufferSize",
    ),
    "device/native-agent/app/src/main/aidl/org/stayturgid/agent/IStayTurgidService.aidl": (
        "IStayTurgidService",
        "destroy",
        "pingAwake",
        "runComonitor",
        "repairCatastrophic",
        "repairTailscale",
        "ensureAdbBaseline",
    ),
    "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/CatastrophicRepair.kt": (
        "CatastrophicRepair",
        "repair",
        "tryShellWirelessRepair",
        "ensureAdbBaseline",
        "headlessStart",
        "repairTailscale",
    ),
    "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/ComonitorProbes.kt": (
        "ComonitorProbes",
        "Status",
        "probe",
        "probePort5555",
        "listeningOn",
        "pgrepMatch",
    ),
    "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/DeviceProfile.kt": (
        "DeviceProfile",
        "PROFILE_PATH",
        "isPrivilegedShellExpected",
        "parsePrivilegedShellExpected",
    ),
    "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/BootReceiver.kt": (
        "BootReceiver",
        "onReceive",
    ),
    "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/SshdRecover.kt": (
        "SshdRecover",
        "SshdRecoverDecision",
        "onStatus",
    ),
    "device/native-agent/app/src/main/kotlin/org/stayturgid/agent/PeerStarter.kt": (
        "PeerStarter",
        "startAll",
    ),
}

_REPO_PATH_RE = re.compile(r"`((?:device|control|ansible|ansible_collections|tests|docs)/[A-Za-z0-9_./-]+)`")
_LOCAL_ABS_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9_.-]+")
_VERDICT_MARKER_RE = re.compile(
    r"<!--[^>]*\b" + "adversary" + "-" + "verdict" + r"\b[^>]*-->",
    re.IGNORECASE,
)
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]+"),
)


def _collect_assignments(stmts: list[ast.stmt], symbols: set[str]) -> None:
    for node in stmts:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            symbols.add(node.name)
            if isinstance(node, ast.ClassDef):
                _collect_assignments(node.body, symbols)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    symbols.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            symbols.add(node.target.id)
        elif isinstance(node, ast.Try):
            _collect_assignments(node.body, symbols)
            for handler in node.handlers:
                _collect_assignments(handler.body, symbols)
            _collect_assignments(node.orelse, symbols)
            _collect_assignments(node.finalbody, symbols)
        elif isinstance(node, ast.If):
            _collect_assignments(node.body, symbols)
            _collect_assignments(node.orelse, symbols)


def _python_defined_symbols(py_path: Path) -> set[str]:
    """Collect module- and class-level symbols defined in *py_path* via AST."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    symbols: set[str] = set()
    _collect_assignments(tree.body, symbols)
    return symbols


def _kotlin_or_aidl_symbol_exists(src_path: Path, symbol: str) -> bool:
    """Return True if *symbol* is declared in a Kotlin or AIDL source file."""
    text = src_path.read_text(encoding="utf-8")
    escaped = re.escape(symbol)
    if src_path.suffix == ".aidl":
        decl_re = re.compile(rf"\b(?:interface\s+{escaped}|{escaped}\s*\()")
    else:
        decl_re = re.compile(rf"\b(?:class|object|interface|fun|val|var)\s+(?:<[^>]+>\s*)?{escaped}\b")
    return decl_re.search(text) is not None


def _doc_text() -> str:
    assert AUDIT_DOC.is_file(), f"missing audit doc: {AUDIT_DOC}"
    return AUDIT_DOC.read_text(encoding="utf-8")


def test_audit_doc_exists_and_has_required_sections() -> None:
    text = _doc_text()
    assert "Refs #200" in text
    assert "Refs #62" in text
    for heading in REQUIRED_SECTIONS:
        assert heading in text, f"missing required section heading: {heading}"


def test_all_cited_repo_paths_exist() -> None:
    text = _doc_text()
    cited = sorted(set(_REPO_PATH_RE.findall(text)))
    assert cited, "expected audit doc to cite repository paths"
    missing = [rel for rel in cited if not (REPO_ROOT / rel).exists()]
    assert not missing, f"cited repo paths do not exist: {missing}"


def test_all_cited_python_symbols_exist_via_ast() -> None:
    text = _doc_text()
    for rel_path, symbols in PYTHON_SYMBOLS.items():
        py_path = REPO_ROOT / rel_path
        assert py_path.is_file(), f"missing Python file: {rel_path}"
        defined = _python_defined_symbols(py_path)
        for symbol in symbols:
            assert symbol in text, f"symbol {symbol!r} ({rel_path}) no longer cited in audit doc"
            assert symbol in defined, f"symbol {symbol!r} not defined in {rel_path}"


def test_all_cited_kotlin_and_aidl_symbols_exist() -> None:
    text = _doc_text()
    for rel_path, symbols in KOTLIN_AND_AIDL_SYMBOLS.items():
        src_path = REPO_ROOT / rel_path
        assert src_path.is_file(), f"missing Kotlin/AIDL file: {rel_path}"
        for symbol in symbols:
            assert symbol in text, f"symbol {symbol!r} ({rel_path}) no longer cited in audit doc"
            assert _kotlin_or_aidl_symbol_exists(src_path, symbol), f"symbol {symbol!r} not declared in {rel_path}"


def test_audit_doc_has_no_forbidden_markers_paths_or_secrets() -> None:
    text = _doc_text()
    assert _VERDICT_MARKER_RE.search(text) is None, "forbidden HTML verdict marker found"
    assert _LOCAL_ABS_PATH_RE.search(text) is None, "local absolute path found in audit doc"
    for pattern in _SECRET_PATTERNS:
        assert pattern.search(text) is None, f"secret-like pattern matched: {pattern.pattern}"
