# termux_screen_ready

FQCN: `stayturgid.termux.termux_screen_ready`

Wait for an awake, unlocked screen before Termux's first `adb connect localhost:5555`,
run from the control node (`delegate_to: localhost`).

The first `adb connect localhost:5555` from a Termux whose adb key is not yet
authorised raises the "Allow USB debugging?" dialog, and Samsung drops that dialog
silently on the lock screen (`startConfirmation: isLockScreenMode`), so nobody ever
sees it. This module checks `dumpsys window` (`isKeyguardShowing`) and `dumpsys power`
(`mWakefulness`) over the control node's `adb`. When the phone is asleep or locked it
sends one `~/.local/bin/hermes-ping` message and polls until the screen is awake and
unlocked, or fails after `timeout`.

Uses `plain_run_command` from `stayturgid.android_common` so Ansible does not expand
`$VAR` or `~` in command arguments passed through `adb`.

## Parameters

| Parameter                    | Description                                                                                                |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `device`                     | ADB device serial or `host:5555` target (`str`, required). Empty string skips the check.                   |
| `host`                       | Fleet host name used in the ping text (`str`, optional). Falls back to `device` when omitted or empty.     |
| `purpose`                    | Words completing `"unlock <host> for ..."` in the ping and timeout error (`str`, default `deploy-termux`). |
| `timeout`                    | Seconds to wait for the unlock (`int`, default `600`).                                                     |
| `poll_interval`              | Seconds between polls (`int`, default `10`).                                                               |
| `only_unless_key_authorized` | Skip the screen check when Termux's adb key is already authorised (`bool`, default `true`).                |

## Return values

| Key         | Description                                                                                                                                                   |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `checked`   | `bool`. `false` when the check was skipped (empty `device`, check mode, or Termux's adb key is already authorised); `true` otherwise.                         |
| `waited`    | `bool`. `true` when the phone was locked or asleep and the module waited for it; `false` otherwise.                                                           |
| `key_state` | `str`. Termux's adb key state (`authorized`, `unauthorized`, `no-key`, or `unknown`) when read; `""` when skipped or `only_unless_key_authorized` is `false`. |

Always returns `changed: false` on success.

## Behavior and failure modes

- **Empty `device` or check mode:** returns immediately (`changed: false`,
  `checked: false`, `waited: false`, `key_state: ""`) without calling `adb`,
  pinging, or waiting.
- **Key check (`only_unless_key_authorized`):** reads
  `/data/data/com.termux/files/home/.android/adbkey.pub` via `run-as com.termux`
  and looks for its base64 blob in `dumpsys adb`. When `key_state` is
  `authorized`, the module skips the screen check and exits with
  `checked: false`, `waited: false`. States `unauthorized`, `no-key`, and
  `unknown` (for example when `run-as` fails) proceed to the screen check.
- **Screen state:** reads `isKeyguardShowing` (`true`/`false`) from
  `dumpsys window` and `mWakefulness` (`Awake`, `Asleep`, `Dreaming`, or
  `Dozing`) from `dumpsys power`. Only an explicit asleep or locked value
  blocks. An unreadable state (`adb` failure or missing/unrecognised `dumpsys`
  line) proceeds immediately without pinging or waiting so the next `adb` call
  reports the real fault.
- **Ping and timeout:** when asleep or locked, sends one
  `~/.local/bin/hermes-ping` line (`stayturgid: unlock <host or device> for <purpose>`);
  a missing, failing, or timing-out `hermes-ping` is swallowed and does not
  block. Polls every `poll_interval` seconds until awake and unlocked, or fails
  after `timeout` seconds via `fail_json` with `key_state` and a `msg` naming
  the host/device, state (`asleep`, `locked`, or `asleep and locked`), elapsed
  timeout, and `purpose`.

## Example

```yaml
- name: Wait for an unlocked screen before Termux's first adb connect
  stayturgid.termux.termux_screen_ready:
    device: "{{ lookup('stayturgid.android_common.adb_device', inventory_hostname) }}"
    host: "{{ inventory_hostname }}"
  delegate_to: localhost
```

## Where it runs

`stayturgid.termux.termux_userland` (`roles/termux_userland/tasks/main.yml`),
delegated to `localhost` when `stayturgid_no_local_adb` is false, immediately
before `Grant Termux permissions via privileged shell`.

## See also

- Module: `ansible_collections/stayturgid/termux/plugins/modules/termux_screen_ready.py`
- Helpers: `ansible_collections/stayturgid/termux/plugins/module_utils/termux_run_as.py`
- Tests: `tests/python/test_termux_screen_gate.py`
