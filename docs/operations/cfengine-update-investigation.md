# CFEngine update investigation (#63)

> **Update 2026-12-19 (`#351`):** Termux package source
> (`termux/termux-packages` `packages/cfengine/build.sh`) now tracks
> `1:3.29.0` (`TERMUX_PKG_REVISION=3`), and upstream `cfengine/core` 3.29.0
> addresses `CFE-4401` and `CFE-4427`. The "still capped at 3.27.1 by Termux"
> statement below is superseded. Observed device versions are tracked
> separately from upstream-offered packages in
> [Current status (2026-12-19, `#351`)](#current-status-2026-12-19-351);
> fleet-wide parity remains pending live readback.

> **Historical note — 2026-10-24 (djbclark; fleet-cap sentence superseded
> 2026-12-19):** nothing is pinned any more. The Mac control node runs
> homebrew-core's latest `cfengine` (3.28.0 at cutover), kept current by
> site-djbclark's nightly `brew-fast-upgrade`; the vendored `cfengine@3.27.1`
> formula, `just cfengine-pin` and the `prereqs.yml` pin are gone (commit
> `41b10d5`). Being current outranks the policy-syntax-drift risk described
> below: run new `.cf` syntax on a fleet device before relying on it. *(At the
> time, this note stated "The fleet itself is still capped at 3.27.1 by Termux";
> see the 2026-12-19 update above.)*

## Current status (2026-12-19, `#351`)

Upstream package availability and installed host versions are tracked
separately below.

### Upstream-offered package versions (verified 2026-12-19)

These are **source/metadata facts**, not proof of what is installed on any
given host or currently mirrored by a device's configured `apt` repository:

- **CFEngine Core (`cfengine/core`):**
  - Latest non-LTS release: **3.29.0** (tagged `2026-11-06`). `CHANGELOG.md`
    under `3.29.0` lists:
    - `CFE-4401`: `Fixed policy function IsReadable() on Termux platform`
    - `CFE-4427`: `Added Termux for sys.os_name_human when running in Termux
      Linux Environment (Android)` (`cfengine/core#6225`, merged `2026-07-13`;
      also backported to 3.27.x in `#6233` / `3.27.2`).
  - Prior non-LTS release: **3.28.0** (tagged `2026-07-10`).
  - 3.27 LTS branch: **3.27.1** tagged `2026-05-08`; **3.27.2** tagged
    `2026-10-15`; **3.27.3** tagged `2026-10-22`.
- **Homebrew (`Homebrew/homebrew-core` `Formula/c/cfengine.rb`):** **3.29.0**
  (bumped `2026-11-06`, commit `2421456a`; bottle updated `2026-12-11`, commit
  `729c740b`).
- **Termux package source (`termux/termux-packages`
  `packages/cfengine/build.sh`):** **`1:3.29.0`**, `TERMUX_PKG_REVISION=3`
  (checked `2026-12-19`). History after `3.27.1`:
  - `569b295496fa` (`2026-06-13`): bumped to `3.27.1`.
  - `d5aacead9c31` (`2026-09-20`): bumped to `3.28.0` (updated
    `pthread_cancel.patch`).
  - `e091e247621c` (`2026-10-18`): backported `CFE-4427`
    (`termux-os-name-human.patch`).
  - `e78e7f633eca` (`2026-11-17`): bumped to `3.29.0` and removed both
    `packages/cfengine/pthread_cancel.patch` and
    `packages/cfengine/termux-os-name-human.patch`.
  - `61120a3a` (`2026-11-21`) and `f893476ad632` (`2026-11-24`): rebuilt for
    `libyaml` `0.2.6` and `0.2.7`.
  - `599a7bde24dc` (`2026-12-13`): revbumped for `openssl` `4.1.1`.
- **Historical blocker correction (`termux/termux-packages#20803`):** that
  issue was opened `2024-07-09` and **closed `2024-07-21`** after Termux
  packaged `3.23.0`. Termux had carried `packages/cfengine/pthread_cancel.patch`
  since `c1f28f2b` (`2023-07-05`, `3.22.0`) to work around `pthread_cancel` in
  `IsReadableThreadRoutine` on `__ANDROID__`, so the issue did not cap Termux
  at `3.27.1`. That patch was removed when `3.29.0` landed on `2026-11-17`.
- **Published Termux `apt` mirror index:** not queried live from this
  documentation update.

### Observed host versions (point-in-time fleet evidence)

| Host | Observed version | Evidence date | Source / status |
| --- | --- | --- | --- |
| `p7a` | `CFEngine Core 3.29.0` (`$PREFIX/bin/cf-agent` dated `2026-11-24`; `sys.os_name_human` = `Termux`) | `2026-12-01` | Read-only SSH recorded in `#351`; not re-verified on `2026-12-19` |
| `t2e` | `CFEngine Core 3.29.0` (`$PREFIX/bin/cf-agent` dated `2026-11-24`) | `2026-12-01` | Read-only SSH recorded in `#351`; not re-verified on `2026-12-19` |
| `s24` | **Unverified** (pending live readback) | `2026-12-01` | Offline over SSH in `#351` |
| `hd8` | **Unverified at 3.29.0** (pending live readback; last recorded `3.27.1` / `apt` `1:3.27.1` on `2026-07-28`) | `2026-12-01` | Offline over SSH in `#351` |
| Mac control node | **Unverified** (pending live readback; `3.28.0` recorded at `2026-10-24` unpin cutover) | `2026-10-24` | Unpinned homebrew-core `cfengine` (`41b10d5`); not queried live in `#351` or on `2026-12-19` |

### Pending live readback (fleet owner)

Before asserting fleet-wide version parity in `#351`:

- `s24` and `hd8`: run `cf-agent -V` and `apt list -a cfengine` once reachable
  over SSH.
- `p7a` and `t2e` (optional refresh): re-run `cf-agent -V` and
  `apt list -a cfengine` if confirming current state after the `2026-12-13`
  Termux `openssl` `4.1.1` revbump.
- Mac control node: run `cf-agent --version`, `cf-promises --version`, and
  `brew list --versions cfengine`.

## Historical snapshot (2026-07-28)

The remainder of this document records the original `#63` investigation as of
`2026-07-28`, before the Mac pin was removed (`2026-10-24`) and before Termux
packaged `3.28.0` (`2026-09-20`) and `3.29.0` (`2026-11-17`). Do not cite
these sections as current upstream or fleet-wide status.

- **Control node (Mac):** CFEngine Core **3.27.1**, installed via a
  vendored, versioned Homebrew formula
  (`packaging/homebrew/cfengine@3.27.1.rb`, tapped as
  `cfengine-local/cfengine`) and pinned via `brew pin` so `brew upgrade`
  can't bump it — see `ansible/roles/control_node/tasks/prereqs.yml`. The pin's
  own comment is explicit about why: _"we want the version pinned to the
  Termux fleet (3.27.1), not homebrew-core's latest."_
- **Fleet (Termux/Android):** CFEngine Core **3.27.1** (`1:3.27.1` per
  `apt`), observed live on hd8 via SSH on `2026-07-28` — matched the control
  node at that time.
- **Latest CFEngine Community release (as of 2026-07-28):** **3.28.0**,
  released `2026-07-10` (per cfengine.com's release feed).

## Why the control node and fleet were pinned together

*(Architecture still applies; the Mac pin itself was removed `2026-10-24` in
`41b10d5`.)*

`just cf-run` is **pure SSH** — for each device it SSHes in and runs that
device's own local `cf-agent` against its own local policy file
(`~/.stayturgid/cfengine/stayturgid.cf`); see `just/cfengine.just:cf-run`.
The control node's own `cf-agent`/`cf-promises` binaries are never invoked
against a live device at all — they're used purely for **local policy
authoring**: `just check`'s `cf-promises`-based syntax validation of
`.cf` sources before they're ever pushed out (confirmed via
`device/termux/cfengine/policy/cf-runagent-wrapper.sh`, which is the actual
per-device execution wrapper `cf-serverd`'s `cfruncommand` invokes).

So there's no CFEngine-to-CFEngine network protocol between control node
and fleet to keep compatible here — the real risk of a version mismatch is
**policy-syntax drift**: authoring `.cf` policy against a newer
`cf-promises` that accepts syntax the fleet's older `cf-agent` can't
actually parse/run, which would fail silently or confusingly on-device. The
former pin existed to prevent that class of bug.

## Historical analysis (2026-07-28) — superseded

> **Superseded:** On `2026-07-28`, `hd8`'s `apt list -a cfengine` showed only
> `1:3.27.1`. The paragraph below misstated `termux/termux-packages#20803` as
> an open blocker preventing newer packages; `#20803` had already closed
> `2024-07-21`, and Termux carried `pthread_cancel.patch` until `3.29.0`
> removed it on `2026-11-17`. See [Current status](#current-status-2026-12-19-351).

Termux's official package repository (the one every managed device in this
fleet was configured against) topped out at CFEngine `1:3.27.1` on `hd8` on
`2026-07-28` — confirmed live via `apt list -a cfengine`, no newer version
listed. At the time, this was attributed to a **known upstream portability
blocker**: CFEngine core (from roughly 3.21.x onward) used `pthread_cancel`,
which Android's Bionic libc doesn't provide, so newer CFEngine core failed
to build under Termux's toolchain without patching
(`termux/termux-packages#20803`, tracked upstream as CFEngine's own
`CFE-4401`, with a fix PR submitted against `cfengine/core`).

Given that snapshot, bumping **only** the control node's pinned Homebrew
formula to 3.28.0 while the fleet stayed on 3.27.1 would have:

- Done nothing for the fleet (the whole reason the issue exists — `just
  cf-run` doesn't touch the control node's binary at all in normal
  operation).
- Actively reintroduced the policy-syntax-drift risk the pin was created to
  prevent, for zero fleet-side benefit.

## Historical recommendation (2026-07-28) — superseded

- **No version bump that unit.** At the time, 3.27.1 on control node + `hd8`
  matched.
- **Target, once unblocked:** whatever CFEngine Community release first
  included a Bionic-compatible fix for `CFE-4401`. *(Since satisfied upstream
  in `3.29.0`; the vendored `packaging/homebrew/cfengine@3.27.1.rb` formula
  was removed in `41b10d5` on `2026-10-24`.)*
- **No action item to track proactively** — periodically re-checking
  `apt list -a cfengine` on a device whenever CFEngine policy work was already
  happening was considered sufficient.
- `just cf-run` itself needed no changes — it already worked end-to-end at
  that version.

## Historical verification (2026-07-28)

- `cf-agent --version` / `cf-promises --version` on the control node
  (`2026-07-28`): `3.27.1`.
- Live SSH to `hd8` (`2026-07-28`): `cf-agent --version` → `3.27.1`;
  `apt list -a cfengine` → only `1:3.27.1` available at that time.
- Read `ansible/roles/control_node/tasks/prereqs.yml`,
  `just/cfengine.just:cf-run`, and
  `device/termux/cfengine/policy/cf-runagent-wrapper.sh` to confirm the
  actual execution architecture (pure SSH + local device execution, no
  control-node-to-fleet CFEngine protocol) rather than assuming one.
