# FIRERPA process keepalive ownership audit (issue #200)

**Refs #200**, **Refs #62**.  
**Status:** investigation only — no production code changes in this PR.  
**Audit date:** 2026-12-20 (derived from `master` source at `8933ce9a`).

Context: [agent-apk-migration-candidates.md](agent-apk-migration-candidates.md)
("FIRERPA process keepalive — Investigate, don't move yet"),
[tailscale-repair-redundancy-audit.md](tailscale-repair-redundancy-audit.md),
and
[handoff-2026-07-24-firerpa-ownership.md](sessions/handoff-2026-07-24-firerpa-ownership.md).

## 1. Current keepalive implementations and verified code paths

FIRERPA provides the control node's out-of-band mutual-TLS gRPC (and optional
SSH) channel on TCP port `65000`. Today, **no single component supervises
FIRERPA across all host classes**, and **no lock coordinates concurrent
`firerpa_lifecycle.py start` invocations**.

### Summary of actors on `master`

| Component                                                                         | Runtime identity                                                | Role for FIRERPA today                                                                                                                                           | Cadence / trigger                                                                                                                                                | Restarts FIRERPA itself?                                   |
| --------------------------------------------------------------------------------- | --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `device/termux/py/start_adb.py`                                                   | Termux app UID (`u0_a*`), shelling out as uid `2000`            | Boot launch (`startup_firerpa`) and periodic keepalive (`_monitor_firerpa`) via `firerpa_lifecycle.py`                                                           | At boot before the 30 s `STAYTURGID_BOOT_SETTLE_SEC` sleep, then each `daemon_loop` cycle (900 s deployed via `STAYTURGID_INTERVAL_SEC`; 300 s default if unset) | **Yes** (when `STAYTURGID_FIRERPA_ENABLED=1`)              |
| `ansible_collections/stayturgid/firerpa/roles/firerpa/files/firerpa_lifecycle.py` | Termux or Mac Python, shelling out as uid `2000`                | Validates SHA-256 driver pairs, restores signed `aab.zip`, starts server, swaps in patched `aab.zip`, restarts UIAutomation helpers                              | Invoked by `start_adb.py`, `firerpa_health_monitor.py`, and Ansible `service.yml`                                                                                | **Yes** (worker controller; no daemon loop)                |
| `control/bin/firerpa_health_monitor.py`                                           | Mac launchd (`com.stayturgid.firerpa-health`)                   | Probes gRPC `:65000`, sshd `:8022`, and Shizuku `:5555`; calls `recover_device` on unreachable hosts **only** when `firerpa_recovery_mode` is `control-node-adb` | `StartInterval` from `stayturgid_interval_sec` (`900` s in `ansible/roles/control_node/defaults/main.yml`) via `firerpa-health.plist.j2`                         | **Only** for `control-node-adb` hosts (e.g., Fire OS)      |
| `control/bin/firerpa_heal.py`                                                     | Mac CLI / imported fallback                                     | Connects **over** FIRERPA gRPC to repair sshd, Shizuku, and Termux bootloop (`restart_bootloop` opens `TermuxActivity`)                                          | On demand, or from `fleet_health_monitor.py` `_try_firerpa_heal_fallback` (30-min cooldown `FIRERPA_HEAL_COOLDOWN_SEC`)                                          | **No** (consumes FIRERPA; returns `rc=1` when unreachable) |
| `ansible_collections/stayturgid/firerpa/roles/firerpa/tasks/service.yml`          | Mac Ansible (`delegate_to: localhost`)                          | Runs `firerpa_lifecycle.py start --adb-target` during `ansible/playbooks/fleet/firerpa.yml` deploys                                                              | Deploy-time only                                                                                                                                                 | **Yes** (at deploy time only)                              |
| `device/native-agent/app/src/main/kotlin/org/stayturgid/agent/`                   | App UID (`HostService` FGS) + uid `2000` (`ShizukuUserService`) | Monitors port `5555`, Shizuku, sshd (probe + `RUN_COMMAND` wake), Wi-Fi, and Tailscale. **No FIRERPA probe or launcher exists.**                                 | Post-Shizuku-bind, then every `COMONTOR_INTERVAL_MS` (20 min + stagger)                                                                                          | **No**                                                     |

> **Correction against issue #200's summary:** Issue #200 notes "Mac
> `firerpa_heal.py` steps in when SSH/ADB are down." In source,
> `control/bin/firerpa_heal.py` (`heal_device`, `is_sshd_alive`,
> `is_port_5555_alive`, `is_shizuku_alive`, `is_bootloop_alive`, `restart_sshd`,
> `restart_shizuku`, `restart_bootloop`) repairs **other** services _through_
> FIRERPA gRPC when SSH/ADB are down — it does not restart FIRERPA itself.
> Note also that `BOOTLAUNCH` is defined in `control/bin/firerpa_heal.py` but
> unused; `restart_bootloop` launches `com.termux/.app.TermuxActivity` and
> sleeps 5 s. The Mac daemon that actually restarts FIRERPA is
> `control/bin/firerpa_health_monitor.py` (`recover_device`), and only for
> hosts declaring `firerpa_recovery_mode: control-node-adb`. On standard
> shell-capable hosts (`recovery_mode="none"`), no Mac daemon restarts FIRERPA
> after boot.

### Termux boot supervisor (`device/termux/py/start_adb.py`)

`device/termux/boot/start-adb.sh` runs `start_adb.py`, whose `main` acquires a
wakelock, ensures sshd and `cf-serverd`, checks `_running_bootloop_pid` against
`BOOTLOOP_PID_FILE` (`~/.stayturgid/run/bootloop.pid`) so only one loop runs
per device, forks/setsids a detached child, writes the PID file, and invokes
`startup_firerpa` followed by `daemon_loop`.

- **Configuration and env drift:** `start_adb.py` loads `~/.stayturgid/env`
  once at import and defines `FIRERPA_DIR` (default
  `/data/local/tmp/firerpa/server`), `FIRERPA_PORT` (`65000`),
  `FIRERPA_CERTIFICATE` (`/data/local/tmp/firerpa/server/lamda.pem`),
  `FIRERPA_ROOT` (`/data/local/tmp/firerpa`), `FIRERPA_LIFECYCLE`
  (`/data/local/tmp/firerpa/firerpa_lifecycle.py`), and `RISH`
  (`~/.stayturgid/bin/rish`). Both `startup_firerpa` and `_monitor_firerpa`
  default `STAYTURGID_FIRERPA_ENABLED` to `"1"`. That matches
  `ansible_collections/stayturgid/termux/roles/termux_userland/tasks/main.yml`
  (renders `STAYTURGID_FIRERPA_ENABLED` with `default(true)`) and
  `control/lib/firerpa_fleet.py` (`FirerpaTarget`, `get_fleet`, default
  enabled `True`), but **contradicts**
  `ansible_collections/stayturgid/firerpa/roles/firerpa/defaults/main.yml`,
  where `firerpa_enabled: false` (opt-in per host).
- **Cadence:** `startup_firerpa` runs inside the forked child _before_
  `daemon_loop` sleeps `STAYTURGID_BOOT_SETTLE_SEC` (30 s). `_monitor_firerpa`
  runs near the end of every `daemon_loop` cycle (just before
  `_monitor_otelcol`; 900 s as deployed by
  `ansible_collections/stayturgid/termux/roles/termux_userland/tasks/main.yml`;
  300 s default if unset).
- **Transport resolution:** `_firerpa_alive` calls `_shell_run` with
  `ss -ltn 2>/dev/null | grep -q ':{FIRERPA_PORT} '`. `_shell_transport` first
  checks `_localhost_adb_state` (via `_adb_connect` / `stayturgid_shell.py`
  and `id -u` == `2000`), returns `ADB_UNAUTHORISED` when Termux's ADB key is
  waiting on an authorization dialog (avoiding a `rish` restart that would
  stack dialogs), and otherwise uses `RISH` _only_ to run
  `setprop service.adb.tcp.port 5555; setprop ctl.restart adbd` and wait for
  `localhost:5555`. It **never** returns a direct `rish` transport, because a
  FIRERPA child started inside a Shizuku `rish` binder shell dies when that
  shell closes even with `nohup`/`setsid`. Consequently, the
  `else: lifecycle_cmd.extend(["--rish", RISH])` branch inside
  `_launch_firerpa_via_shell` is currently unreachable.
- **Pre-flight and timeout mismatch:** `_launch_firerpa_via_shell` verifies
  `bin/python3` is executable and both `FIRERPA_CERTIFICATE` and
  `FIRERPA_LIFECYCLE` are readable via `_shell_run`, then invokes
  `sys.executable` (Termux Python 3) on `FIRERPA_LIFECYCLE start` with
  `timeout=75` and **no `--timeout` flag**. Because `firerpa_lifecycle.py`
  defaults `--timeout` to `30.0` s per wait phase (port open, original helpers
  ready, replacement helpers ready), a slow boot can exceed 75 s and trigger
  the post-timeout 10 × 2 s `_firerpa_alive` poll loop while the child
  controller may still be mid-swap.

### Lifecycle controller and coexistence driver (`firerpa_lifecycle.py`)

`ansible_collections/stayturgid/firerpa/roles/firerpa/files/firerpa_lifecycle.py`
(`FirerpaLifecycle`, `ShellTransport`, `LifecycleError`, `_wait_for`,
`_transport_from_args`, `main`) handles FIRERPA v10.9+ integrity validation
and accessibility coexistence:

1. `validate` checks that `lamda.pem`, `active_driver` (globbed once under
   `server/lib/python3.*/site-packages/lamda/aab.zip`),
   `overrides/aab.zip.signed`, `overrides/aab.zip.patched`, and
   `server/bin/launch.sh` exist, and checks the SHA-256 pair of the signed and
   patched archives against `SUPPORTED_DRIVERS` (pinned in lockstep with
   `DriverPatch` / `SUPPORTED_DRIVERS` in
   `ansible_collections/stayturgid/firerpa/roles/firerpa/files/firerpa_service_patch.py`:
   `10.9`, `10.12`, and `10.14`).
2. `start` short-circuits when `_port_open` is true, `_remote_sha256` matches
   a patched digest in `SUPPORTED_DRIVERS`, and `driver_pids` is non-empty.
3. `_launch_signed_server` copies `overrides/aab.zip.signed` via
   `_copy_atomic`, deletes `/data/local/tmp/usr/lamda.pid`, runs
   `nohup sh .../bin/launch.sh --port=... --certificate=... > /data/local/tmp/firerpa/server.log 2>&1 < /dev/null &`,
   and waits for `_port_open` (tolerating an `adb` client timeout if the
   listener opens).
4. `_activate_coexistence_driver` waits for `driver_pids` to detect the
   original UIAutomation helper PIDs, swaps `overrides/aab.zip.patched` into
   place via `_copy_atomic`, sends `kill` (escalating to `kill -9`) to the
   original PIDs, waits for new helper PIDs (`self.driver_pids() - original_pids`),
   and re-checks `_port_open`.
5. **No embedded-Python parenting:** `firerpa_lifecycle.py`'s module docstring
   records that it runs under Mac or Termux Python because FIRERPA's embedded
   `/data/local/tmp/firerpa/server/bin/python3` applies a restrictive security
   policy and cannot parent another FIRERPA process.
6. **Fixed staging path and no lock:** `_copy_atomic` always writes to
   `.{destination.name}.stayturgid.tmp` with `chmod 0644` and `mv -f`, and
   `start` takes no lock file or lease.

### Android 16 `@aab.zip` driver-detection context (#344)

Open issue **#344** reports that on Android 16 (SDK 36, `t2e`, FIRERPA
10.12), `driver_pids` failed to match `/proc/$pid/maps` because ART maps the
dex from memory as:

`[anon:dalvik-classes.dex extracted in memory from @aab.zip]`

with no `/site-packages/lamda/aab.zip` file path, causing `start` to time out
with `ERROR: FIRERPA UIAutomation helpers did not start` even though the server
and helpers were running.

**Verified state on `master`:** commit `9074d737` (2026-11-21) has **already**
fixed this in `firerpa_lifecycle.py` via `DRIVER_MAPPING_MARKERS` (matching
either `DRIVER_ARCHIVE_FRAGMENT` = `"/site-packages/lamda/aab.zip"` or
`"extracted in memory from @aab.zip"`), with regression coverage in
`tests/python/test_firerpa_lifecycle.py`
(`test_driver_pids_matches_android16_in_memory_dex_mapping` and
`test_driver_pids_parses_remote_process_list`). Issue #344 remains open on
GitHub pending close-out or device confirmation. Any future rewrite or Kotlin
port must preserve both mapping markers (and remain easy to update if Android
17+ alters the anonymous mapping name).

### Mac-side monitoring, recovery, and Ansible deployment

- `control/bin/firerpa_health_monitor.py` (scheduled by
  `ansible/roles/control_node/templates/firerpa-health.plist.j2` every 900 s):
  uses `certificate_path` (`control/lib/firerpa_auth.py`, `DEFAULT_CERTIFICATE`
  = `~/.config/stayturgid/firerpa.pem`) and `get_fleet`
  (`control/lib/firerpa_fleet.py`). `check_device` checks gRPC `server_info`,
  sshd (`:8022`), and Shizuku (`:5555` + `pgrep`). Only when
  `target.recovery_mode == RECOVERY_MODE_CONTROL_NODE_ADB` (`"control-node-adb"`)
  does `main` call `recover_device`, which picks `<ip>:5555` or `usb_serial`
  via `_recovery_adb_target` / `_adb_reachable` and executes `LIFECYCLE`
  (`firerpa_lifecycle.py start`) with `timeout=120`, then polls
  `RECOVERY_READY_ATTEMPTS` (30) × `RECOVERY_READY_INTERVAL_SECONDS` (10 s) for
  Fire HD 8's slow post-boot startup.
- `control/bin/firerpa_mcp.py` (via
  `ansible/roles/control_node/templates/firerpa-mcp.plist.j2`) consumes the
  same FIRERPA gRPC endpoint and certificate; it is not a keepalive owner.
- `control/bin/fleet_health_monitor.py` (`_try_firerpa_heal_fallback`) invokes
  `firerpa_heal.heal_device` when ADB and SSH are both down and TCP `:65000`
  accepts a connection, rate-limited by `FIRERPA_HEAL_COOLDOWN_SEC` (30 min).
- Ansible role `ansible_collections/stayturgid/firerpa/roles/firerpa/tasks/`:
  - `main.yml` runs `resolve_release.yml`, `install.yml`, `configure.yml`, and
    `service.yml` when `firerpa_enabled` is true, or `uninstall.yml` when false.
  - `install.yml` extracts the arm64 server archive to
    `/data/local/tmp/firerpa/server`, stores `overrides/aab.zip.signed` and
    `overrides/aab.zip.patched`, pushes `firerpa_lifecycle.py` with
    `chmod 0755`, and records `.stayturgid-firerpa-version`.
  - `configure.yml` pushes `lamda.pem` to
    `/data/local/tmp/firerpa/server/lamda.pem` with `chmod 600` (owned by uid
    `2000`) and writes `server/properties.local`.
  - `service.yml` runs `firerpa_lifecycle.py start --adb-target` from the Mac.
  - `uninstall.yml` kills `lamda` / processes executing from
    `server/*`, removes `/data/local/tmp/usr/lamda.pid`, and deletes
    `/data/local/tmp/firerpa` and `/data/local/tmp/usr`.
- `tests/healing_registry.json` tracks `FIRERPA-SECURE-RUNNING` with
  `must_cover: ["termux_repair", "ansible_deploy"]` and
  `should_cover: ["fleet_health"]`. Any ownership move away from Termux must
  update this registry entry in the same change.

### Native-agent capabilities and gaps (`device/native-agent/`)

Verified capabilities today:

- `BootReceiver` (`BootReceiver.kt`, `onReceive`) starts `HostService` on
  `ACTION_BOOT_COMPLETED` and `ACTION_MY_PACKAGE_REPLACED`.
- `HostService` (`HostService.kt`) runs as a `specialUse` foreground service
  (`AndroidManifest.xml`: `FOREGROUND_SERVICE_SPECIAL_USE`,
  `RECEIVE_BOOT_COMPLETED`, `INTERNET`, `com.termux.permission.RUN_COMMAND`).
  It keeps `ShizukuUserService` bound (`startBindWatchdog` every
  `UNBOUND_RETRY_MS` = 30 s; `INITIAL_BIND_RETRY_MS` = 300 s;
  `BIND_PENDING_GRACE_MS` = 20 s; `REBIND_AFTER_DISCONNECT_MS` = 2 s), runs
  `startHeartbeatLoop` / `callComonitor` every `COMONTOR_INTERVAL_MS` (20 min +
  stagger), and runs `startPeerStartLoop` (`PeerStarter.startAll`, every
  `PEERSTART_INTERVAL_MS` = 20 min + stagger) in the app process without local
  Shizuku. `PING_INTERVAL_MS` is 5 min (interactive only).
- `ShizukuUserService` (`ShizukuUserService.kt`) runs as uid `2000` under
  Shizuku (`daemon(true)`), implements `IStayTurgidService`
  (`IStayTurgidService.aidl`: `destroy`, `pingAwake`, `runComonitor`,
  `repairCatastrophic`, `repairTailscale`, `ensureAdbBaseline`), calls
  `reapStaleUserServices` on construction, runs `ensureLogBufferSize`, and
  calls `System.exit(0)` in `destroy`.
- `ComonitorProbes` (`ComonitorProbes.kt`: `probe`, `Status`, `probePort5555`,
  `listeningOn`, `pgrepMatch`) notes Fire OS can hide sockets from `/proc` even
  for uid `2000`, so `listeningOn` falls back to `ss -ltn`.
- `CatastrophicRepair` (`CatastrophicRepair.kt`: `repair`,
  `tryShellWirelessRepair`, `ensureAdbBaseline`, `headlessStart`,
  `repairTailscale`) handles port `5555` and Tailscale; `SshdRecover`
  (`SshdRecover.kt`, `SshdRecoverDecision`, `onStatus`) recovers Termux `sshd`
  via `RUN_COMMAND` after two consecutive down probes.
- `DeviceProfile` (`DeviceProfile.kt`) reads `PROFILE_PATH`
  (`/sdcard/stayturgid/state/device.json`) via regex for
  `privilegedShellExpected` (`isPrivilegedShellExpected`,
  `parsePrivilegedShellExpected`).

Concrete gaps preventing a drop-in move to the native agent:

1. **No Python 3 under uid `2000`:** `firerpa_lifecycle.py` is Python 3,
   Android shell uid `2000` has no system Python, Termux's private Python is
   isolated from uid `2000`, and FIRERPA's embedded `bin/python3` cannot parent
   another FIRERPA process. The agent would have to port the entire
   validation / SHA-256 / atomic-swap / helper-restart state machine to Kotlin.
2. **No FIRERPA config in `device.json`:**
   `ansible_collections/stayturgid/termux/roles/termux_userland/templates/device.json.j2`
   contains no `firerpaEnabled`, port, install dir, or certificate path fields.
   Those live in `~/.stayturgid/env` (Termux-private) and Ansible hostvars.
3. **No FIRERPA probe or AIDL surface:** `ComonitorProbes`,
   `IStayTurgidService`, `ShizukuUserService`, and `CatastrophicRepair` contain
   no FIRERPA probe, mapping-marker logic, or lifecycle launcher.
4. **Shizuku dependency (circular when Shizuku is down):** `ShizukuUserService`
   cannot bind or run as uid `2000` unless Shizuku itself is up and authorized.
   Moving keepalive there removes the _Termux_ dependency, but introduces a
   _Shizuku_ dependency (and on Fire OS `control-node-adb` hosts, Shizuku can
   fail to self-start across reboots).
5. **Lifecycle-teardown hazard:** `HostService.onDestroy` and stuck-bind reset
   (after `BIND_PENDING_GRACE_MS` = 20 s) call `unbindUserService(remove = true)`,
   `ShizukuUserService.destroy` calls `System.exit(0)`, and
   `reapStaleUserServices` kills superseded `:userservice` PIDs on APK upgrade.
   Any child launched directly by `:userservice` must be proven to detach from
   that process group / cgroup / binder lifetime before relying on it.
6. **Slower steady-state cadence:** `COMONTOR_INTERVAL_MS` is 20 min + stagger
   versus Termux's 15 min deployed (`STAYTURGID_INTERVAL_SEC=900`, 5 min
   default when unset).

### Key verified paths, ports, and permissions

- Ports: FIRERPA gRPC/SSH `:65000`; ADB TCP `:5555`; Termux sshd `:8022`.
- On-device paths (uid `2000`): `/data/local/tmp/firerpa/server`,
  `/data/local/tmp/firerpa/server/lamda.pem` (`0600`),
  `/data/local/tmp/firerpa/server/bin/python3`,
  `/data/local/tmp/firerpa/server/bin/launch.sh`,
  `/data/local/tmp/firerpa/server/properties.local`,
  `/data/local/tmp/firerpa/server.log`,
  `/data/local/tmp/firerpa/firerpa_lifecycle.py` (`0755`),
  `/data/local/tmp/firerpa/overrides/aab.zip.signed`,
  `/data/local/tmp/firerpa/overrides/aab.zip.patched`,
  `/data/local/tmp/firerpa/.stayturgid-firerpa-version`,
  `/data/local/tmp/usr/lamda.pid`.
- Termux/shared paths: `~/.stayturgid/env`, `~/.stayturgid/run/bootloop.pid`,
  `~/.stayturgid/bin/rish`, `/sdcard/stayturgid/state/device.json`.
- Control-node path: `~/.config/stayturgid/firerpa.pem` (overridden by
  `FIRERPA_CERTIFICATE`).

## 2. Failure modes of naive dual-supervision

Running two uncoordinated supervisors (for example, adding FIRERPA keepalive to
`HostService` / `ShizukuUserService` while leaving `start_adb.py` active, or
running `firerpa_health_monitor.py` alongside `start_adb.py` on the same host)
fails in four concrete ways grounded in the current code:

1. **PID, port, and driver-swap races:** `FirerpaLifecycle._copy_atomic` uses a
   fixed temp path (`.{destination.name}.stayturgid.tmp`), not a PID-unique
   file, and `FirerpaLifecycle.start` takes no lock (unlike
   `device/termux/tasker/recover-lock.sh` or `stayturgid_shell.py`'s
   `adb_auth_marker` / `_take_adb_auth_lock`). Concurrent callers can:
   - overwrite `.aab.zip.stayturgid.tmp` mid-copy, corrupting the swap or
     causing `mv -f` failure;
   - swap `aab.zip.patched` in while the other caller is launching the signed
     server (breaking FIRERPA's startup integrity check) or swap
     `aab.zip.signed` over an active patched driver (silently suppressing
     ordinary Android accessibility services with flag `0`);
   - both observe `_port_open` == true with the signed digest during startup,
     both enter `_activate_coexistence_driver`, and race `kill` / `kill -9`
     against `driver_pids`, killing each other's freshly spawned replacement
     helpers;
   - both run `rm -f /data/local/tmp/usr/lamda.pid` and spawn competing
     `launch.sh` instances fighting for `:65000`.
2. **`rish` session-close and `UserService` teardown child termination:**
   `start_adb.py` explicitly documents that a FIRERPA child launched directly
   inside a Shizuku `rish` binder shell dies when that session closes even with
   `nohup`/`setsid` (which is why `_shell_transport` only uses `rish` to
   restart persistent `adbd`, leaving the `--rish` branch in
   `_launch_firerpa_via_shell` unreachable). A naive native-agent launch from
   `ShizukuUserService` faces the parallel risk that Shizuku server restart,
   `HostService`'s 20 s `BIND_PENDING_GRACE_MS` reset (`unbindUserService`),
   `HostService.onDestroy`, or `reapStaleUserServices` on APK upgrade tears
   down the `:userservice` process group or cgroup and kills FIRERPA along
   with it.
3. **uid-`2000` vs Termux UID ownership and visibility mismatches:**
   - `configure.yml` sets `lamda.pem` to `chmod 600` (owned by uid `2000`).
     Termux's app UID cannot read `lamda.pem` directly, cannot write
     `/data/local/tmp/firerpa/` or `/data/local/tmp/usr/lamda.pid`, and on
     Fire OS cannot execute `shell_data_file` content directly.
   - A lock file kept under Termux's private `~/.stayturgid/` (like
     `bootloop.pid` or `adb-auth-wait.lock`) is invisible to uid `2000` and the
     native agent, while `/sdcard/` is FUSE-backed and unsuitable for reliable
     POSIX `flock` or atomic cross-UID rename (noted in `start_adb.py`
     `_rotate_logs`).
   - Termux runs `firerpa_lifecycle.py` with Termux `sys.executable`, whereas
     uid `2000` has no system Python 3. A naive supervisor split cannot assume
     both actors can invoke the same Python helper or share Termux-owned state
     files.
4. **Double-restart thrashing and timeout/flag drift:**
   - `start_adb.py` gives `firerpa_lifecycle.py` a 75 s subprocess timeout with
     the default 30 s per-phase `--timeout` (three phases can exceed 75 s),
     while `firerpa_health_monitor.py` uses `timeout=120`. One caller can time
     out and re-enter `_firerpa_alive` retry loops while another is mid-swap.
   - `STAYTURGID_FIRERPA_ENABLED` defaults to `1` in `start_adb.py` and
     `termux_userland/tasks/main.yml`, while `firerpa/defaults/main.yml`
     defaults `firerpa_enabled` to `false`. During rollout or temporary
     disable, one supervisor can keep restarting a server another intends down.
   - During `_activate_coexistence_driver`, helper PIDs are intentionally
     killed and replaced; a second supervisor probing helper health or `:65000`
     inside that window interprets transient disappearance as failure and
     triggers a full server restart loop.

## 3. Options compared

| Dimension                        | Option A: Retain Termux + Mac (hardened)                                              | Option B: Move on-device keepalive to native agent                                                                    | Option C: Split boot vs watchdog                                                                                 |
| -------------------------------- | ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Sole on-device owner             | Termux `start_adb.py` (`startup_firerpa`, `_monitor_firerpa`)                         | `HostService` + `ShizukuUserService` (Kotlin port of `firerpa_lifecycle.py`)                                          | Boot: Termux (or agent). Watchdog: agent (or Termux). Both touch the same FIRERPA runtime                        |
| Out-of-band owner                | Mac `firerpa_health_monitor.py` (currently `control-node-adb`; optionally expandable) | Mac `firerpa_health_monitor.py` (still required for Fire OS / Shizuku-down hosts)                                     | Mac `firerpa_health_monitor.py`                                                                                  |
| Cross-UID lock required?         | Yes, **simple mutex** around `firerpa_lifecycle.py start` (Termux, Mac, Ansible)      | Yes, **simple mutex** between agent, Mac, and Ansible `service.yml`                                                   | Yes, **full lease + owner marker + transition grace window** across Termux UID, app/uid-`2000`, Mac, and Ansible |
| Language / duplication cost      | None — keeps single Python `firerpa_lifecycle.py`                                     | High — full Kotlin rewrite of `FirerpaLifecycle` + dual maintenance for `SUPPORTED_DRIVERS` and Android 16/17 markers | Medium–high — still needs Kotlin lifecycle logic (or probe-only + Termux wake) plus lease state machine          |
| Survives Termux bootloop death?  | **No** on-device alone (requires `firerpa_heal` wake or Mac ADB recovery)             | **Yes**, if Shizuku and `:userservice` are healthy and child survival is proven                                       | Only if watchdog owns restart without Termux (which pulls in Option B's full Kotlin cost)                        |
| Survives Shizuku death / unauth? | **Yes** while `localhost:5555` adbd stays up (no Shizuku needed after adbd is open)   | **No** — `ShizukuUserService` cannot execute uid-`2000` commands without Shizuku binder                               | Inherits failure mode of whichever side holds the watchdog                                                       |
| Risk of thrashing / regression   | **Low** (one owner, existing tested script)                                           | **Medium–high** (new Kotlin state machine, `UserService` teardown/cgroup risk, `healing_registry.json` shift)         | **High** unless lease/epoch fencing and swap-window quiescing are implemented and field-tested                   |
| Effort                           | **Low**                                                                               | **Medium–high**                                                                                                       | **High** (for weakest net simplification)                                                                        |

### Option A — Retain Termux boot-supervisor + Mac out-of-band recovery (hardened)

Keep `start_adb.py` (`startup_firerpa` / `_monitor_firerpa`) as the sole
on-device owner on shell-capable hosts, and keep Mac
`firerpa_health_monitor.py` (`recover_device`) and Ansible `service.yml` as the
out-of-band / deploy-time owners, hardened with:

- An atomic uid-`2000` `mkdir` lock directory under `/data/local/tmp/firerpa/`
  (matching the `device/termux/tasker/recover-lock.sh` `owner` file
  `<pid> <epoch>` stale-break pattern, optionally extended with an `<owner>`
  field for cross-UID attribution) acquired inside `firerpa_lifecycle.py start`,
  so concurrent Termux, Mac, and Ansible invocations serialize cleanly.
- PID/nonce-unique temp filenames in `_copy_atomic` instead of fixed
  `.{destination.name}.stayturgid.tmp`.
- Explicit timeout alignment (`start_adb.py` passes `--timeout` or raises its
  subprocess timeout above `3 * timeout`).
- Cleanup of `start_adb.py`'s unreachable `--rish` branch and
  `firerpa_heal.py`'s unused `BOOTLAUNCH` constant.
- Aligned `firerpa_enabled` default documentation/behavior across
  `ansible_collections/stayturgid/firerpa/roles/firerpa/defaults/main.yml`,
  `ansible_collections/stayturgid/termux/roles/termux_userland/tasks/main.yml`,
  `control/lib/firerpa_fleet.py`, and `start_adb.py`.
- Optional operator choice: let `firerpa_health_monitor.py` recover _any_
  enabled host (not just `control-node-adb`) when gRPC `:65000` is unreachable
  and Mac ADB reaches `:5555` or USB.

**Trade-off:** If both Termux _and_ FIRERPA die simultaneously on a non-Fire
host while Mac ADB is offline, on-device recovery waits for Termux to come
back. On the other hand, this keeps one tested Python lifecycle controller and
does not add a Shizuku circular dependency.

### Option B — Migrate on-device keepalive to native-agent FGS + `UserService`

Port `firerpa_lifecycle.py`'s validation, SHA-256 table, atomic driver swap,
and `DRIVER_MAPPING_MARKERS` logic into Kotlin invoked from
`ShizukuUserService` via a new `IStayTurgidService` method, render FIRERPA
fields into `device.json` for `DeviceProfile`, add a FIRERPA probe to
`ComonitorProbes`, schedule it in `HostService` (faster than 20 min if parity
with Termux's 15 min is required), remove `startup_firerpa` and
`_monitor_firerpa` from `start_adb.py`, and move `FIRERPA-SECURE-RUNNING`
`must_cover` in `tests/healing_registry.json` from `termux_repair` to
`native_agent`.

**Trade-off:** Eliminates the Termux runtime dependency on shell-capable hosts,
but introduces a Shizuku binder dependency, duplicates upstream FIRERPA
version/DEX/Android-16+ tracking in a second language (Kotlin + Python, since
Mac/Ansible still need `firerpa_lifecycle.py` for deploy and Fire OS), and
requires proving detached child survival across `UserService` teardown and
upgrades. It still does not eliminate Mac `control-node-adb` recovery on Fire
OS.

### Option C — Split boot vs watchdog ownership

Have one component own boot launch (e.g., Termux `startup_firerpa`) and the
other own steady-state monitoring (e.g., `HostService` / `ShizukuUserService`
running a probe and either restarting directly or waking Termux).

**Why split ownership requires an atomic lease/owner marker:** Without a
shared, atomic, uid-`2000`-accessible lease marker (for example,
`/data/local/tmp/firerpa/.lifecycle.lock/` storing `<owner> <pid> <boot_id> <epoch> <phase>`),
boot and watchdog overlap deterministically:

- Termux starts `startup_firerpa` immediately before the 30 s settle sleep,
  while `HostService` retries its Shizuku bind for up to
  `INITIAL_BIND_RETRY_MS` (300 s) and runs `callComonitor` immediately upon
  bind. Both land in the same boot window.
- During the signed-to-patched transition, `:65000` is open with the signed
  `aab.zip` and helpers are intentionally killed and restarted; a watchdog
  without a `phase` / lease-expiry check mistakes that transition for a broken
  server and restarts it back to signed.
- A watchdog that can only _probe_ and wake Termux adds a new cross-UID hop
  without removing Termux as the sole recovery engine (and `firerpa_heal.py`
  already wakes Termux from the Mac). A watchdog that can _restart_ FIRERPA
  directly incurs Option B's full Kotlin rewrite _plus_ lease fencing and
  epoch/stale-lock recovery across two supervisors.

Split ownership therefore produces the highest protocol complexity with the
least operational clarity, unless framed strictly as **probe-only monitoring**
(no restart authority on the non-owner side).

## 4. Recommendation and operator decisions required

### Recommendation

**Adopt Option A (harden the current Termux + Mac single-owner model) first, and
do not move FIRERPA keepalive into the native agent (Option B) yet.** Reject
Option C (split restart ownership).

Rationale grounded in `master`:

1. **Avoid duplicating a delicate security-sensitive state machine:**
   `firerpa_lifecycle.py` already encodes SHA-256 lockstep pinning
   (`SUPPORTED_DRIVERS`), atomic signed-to-patched swaps, and Android 16
   `DRIVER_MAPPING_MARKERS`. Keeping one Python implementation shared by
   Termux, Mac recovery, and Ansible prevents drift when upstream FIRERPA or
   Android 17 changes again.
2. **Fix real existing races before changing owners:** Adding an atomic
   `mkdir` lock and unique temp filename in `firerpa_lifecycle.py` eliminates
   the existing concurrent-caller race across Termux, Mac
   `firerpa_health_monitor.py`, and Ansible `service.yml` regardless of any
   future migration.
3. **Avoid trading Termux for Shizuku as a dependency:** `start_adb.py` can
   recover FIRERPA over `localhost:5555` even when Shizuku is down or
   restarting; `ShizukuUserService` cannot.
4. **Revisit Option B only on field evidence:** If real outages show Termux
   dying _simultaneously_ with FIRERPA on standard hosts where Mac ADB is
   unavailable, that data justifies Option B's Kotlin port and lifecycle risk.
   If instead the goal is closing the Termux-dead gap cheaply, expanding
   `firerpa_health_monitor.py` to recover non-`control-node-adb` hosts over Mac
   ADB is far smaller and reuses the existing code path.

### Explicit operator decisions required before writing any code

1. **Ownership choice:** Confirm **Option A** (Termux sole on-device owner +
   Mac out-of-band recovery), or explicitly authorize **Option B** (native-agent
   Kotlin port) or **Option C** (specify which component holds boot vs
   watchdog and approve lease-protocol scope).
2. **Mac recovery scope (`control/bin/firerpa_health_monitor.py`):** Keep
   automatic `recover_device` restricted to `control-node-adb` hosts, or expand
   it (opt-in flag or default) to restart FIRERPA on standard hosts when gRPC
   `:65000` is unreachable and Mac ADB reaches `:5555`/USB? Clarify how
   intentional operator stops should opt out (e.g., inventory flag or marker).
3. **`firerpa_enabled` default alignment:** Reconcile `firerpa_enabled: false`
   in `ansible_collections/stayturgid/firerpa/roles/firerpa/defaults/main.yml`
   with `default(true)` in
   `ansible_collections/stayturgid/termux/roles/termux_userland/tasks/main.yml`,
   `control/lib/firerpa_fleet.py`, and `start_adb.py` (pick either opt-in
   `false` everywhere or explicit hostvars check).
4. **Lock location and stale TTL:** Approve placing the shared atomic `mkdir`
   lock under `/data/local/tmp/firerpa/` (uid `2000`, reachable by Termux via
   ADB, Mac via ADB, and Ansible `service.yml`), with a stale-lock timeout
   covering the worst-case three-phase `firerpa_lifecycle.py` run (e.g.,
   180–240 s).
5. **Cleanup and issue `#344` disposition:** Confirm closing or field-verifying
   issue **#344** on `t2e` (Android 16) given commit `9074d737` is already on
   `master`, and approve removing `start_adb.py`'s unreachable `--rish` branch
   and `firerpa_heal.py`'s unused `BOOTLAUNCH` constant during the Option A
   hardening PR.
6. **Only if Option B is chosen later:** Approve adding `firerpaEnabled`, port,
   install dir, and cert path to `device.json.j2` / `DeviceProfile.kt`, decide
   target steady-state cadence (5 min vs 15 min vs 20 min), and approve a
   `tests/healing_registry.json` ownership transition plan.

## 5. Handoff gates and synthetic test matrix

### Pre-implementation gates

Do not open an implementation PR until all applicable gates pass:

1. Operator records answers to Decisions 1–5 (and 6 if Option B) on issue
   **#200**.
2. Lock specification is written down with exact path, owner string format,
   stale-lock expiry, and cleanup rules in `uninstall.yml`.
3. Any change to which mechanism owns `FIRERPA-SECURE-RUNNING` updates
   `tests/healing_registry.json` in the same commit.
4. Unit tests cover every synthetic scenario below before any live-device run.
5. Device verification (after merge/staging, with operator go-ahead) follows
   the fleet order `s24`, `hd8`, `t2e`, `p7a` (confirming `p7a` API 37 /
   `10.14`, `t2e` Android 16 `@aab.zip`, and `hd8` `control-node-adb`).

### Synthetic test matrix

| ID  | Scenario                                   | Fault / setup injection                                                                                                                                        | Expected invariant / behavior                                                                                                                                                                         | Layer / owner                                                  | Verification mode         |
| --- | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- | ------------------------- |
| T1  | Single-owner lock contention               | Two concurrent `firerpa_lifecycle.py start` calls (simulating Termux + Mac/Ansible)                                                                            | Exactly one acquires the `mkdir` lock and performs swap/launch; the second skips or waits cleanly without touching `.tmp`, `lamda.pid`, or running helper PIDs                                        | `firerpa_lifecycle.py`                                         | Unit + shell harness      |
| T2  | Stale lock recovery                        | Pre-seed lock dir with dead PID or epoch older than TTL (also empty `owner` mid-write)                                                                         | Dead/expired lock is broken once cleanly; live or freshly created lock (empty `owner` within grace window) is never stolen; release only removes own lock                                             | `firerpa_lifecycle.py`                                         | Unit + shell harness      |
| T3  | Atomic driver staging isolation            | Simulate interrupted `_copy_atomic` alongside a second copy                                                                                                    | PID/nonce-unique temp file prevents cross-caller corruption; destination stays either valid signed or valid patched with mode `0644`; no partial archive swapped                                      | `firerpa_lifecycle.py`                                         | Unit                      |
| T4  | `rish`-close survival                      | Simulate `localhost:5555` down with `rish` available; confirm `start_adb.py` command trace                                                                     | `rish` is invoked _only_ for `id -u` and `setprop service.adb.tcp.port 5555; setprop ctl.restart adbd`; `launch.sh` runs solely over persistent `localhost:5555`                                      | `start_adb.py`                                                 | Unit (mocked shell)       |
| T5  | `UserService` teardown survival (Option B) | If Option B is ever built: launch FIRERPA via `ShizukuUserService`, then trigger `destroy`, stuck-bind reset, APK upgrade, and Shizuku restart                 | FIRERPA listener `:65000` and patched helper PIDs survive all four teardown events without dying or re-entering flag-0 state                                                                          | Native agent (`ShizukuUserService`)                            | On-device gate (Option B) |
| T6  | Android 16 `@aab.zip` driver detection     | Fake `/proc/$pid/maps` containing `[anon:dalvik-classes.dex extracted in memory from @aab.zip]`, path-based `/site-packages/lamda/aab.zip`, and unrelated libs | `driver_pids` matches both Android 16 anonymous mapping and legacy path mapping, and excludes unrelated `libc.so` / non-driver mappings (already covered in `tests/python/test_firerpa_lifecycle.py`) | `firerpa_lifecycle.py` (or Kotlin port)                        | Unit + `t2e` field check  |
| T7  | Cert and UID permissions                   | `lamda.pem` mode `0600` owned by uid `2000`; `firerpa_lifecycle.py` mode `0755`; unsupported SHA-256 override pair                                             | Termux app UID never reads `lamda.pem` directly (all checks/launches execute as uid `2000`); invalid SHA-256 pair fails closed before touching `active_driver`                                        | `start_adb.py`, `configure.yml`, `firerpa_lifecycle.py`        | Unit + device check       |
| T8  | Termux-dead, FIRERPA-alive recovery        | Stop `start_adb.py` bootloop while `:65000` remains reachable                                                                                                  | `firerpa_heal.py` connects with `certificate_path`, reports `bootloop=down`, runs `restart_bootloop`, and verifies `is_bootloop_alive` after `TermuxActivity` wake                                    | `control/bin/firerpa_heal.py`                                  | Unit + device check       |
| T9  | Termux-dead and FIRERPA-dead recovery      | Stop both `start_adb.py` and FIRERPA; simulate `control-node-adb` host (and standard host if Decision 2 expands Mac recovery)                                  | `firerpa_health_monitor.py` `recover_device` reaches ADB, runs `firerpa_lifecycle.py start` under lock, and polls until `server_info` responds                                                        | `control/bin/firerpa_health_monitor.py`                        | Unit + `hd8` field check  |
| T10 | Timeout and swap-window safety             | Client returns `-1` while listener opens; slow helper start takes >75 s; concurrent probe checks `:65000` mid-swap                                             | `start_adb.py` timeout covers all three `--timeout` phases; probe sees lock held and waits instead of issuing a second restart; no flag-0 driver remains active                                       | `start_adb.py`, `firerpa_lifecycle.py`                         | Unit                      |
| T11 | `STAYTURGID_FIRERPA_ENABLED=0` / disable   | Host has `firerpa_enabled: false` (incompatible runtime or intentional stop)                                                                                   | Neither `start_adb.py` nor `firerpa_health_monitor.py` attempts launch or logs spurious failure loops; `uninstall.yml` removes lock dir cleanly                                                       | `termux_userland`, `start_adb.py`, `firerpa_health_monitor.py` | Unit + Ansible check      |
| T12 | Rollback and clean exit                    | Revert hardening PR or set `STAYTURGID_FIRERPA_ENABLED=0` and kill/restart `start_adb.py`                                                                      | Device returns cleanly to prior single-owner state with no orphaned lock directory, no stale `.stayturgid.tmp` file, and patched `aab.zip` still active                                               | All layers                                                     | Unit + device drill       |
