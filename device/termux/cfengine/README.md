# stayturgid CFEngine Build project

This directory is a [CFEngine Build (`cfbs`)](https://github.com/cfengine/cfbs)
project that produces the standalone CFEngine policy artifact deployed to Termux.
It intentionally does **not** build on the Masterfiles Policy Framework: Termux
executes the two explicit policy entry points with `cf-agent -f` and
`cf-serverd -f`, rather than running a CFEngine hub.

`policy/` is the source of truth. `out/` is generated and ignored by Git; Ansible
builds and deploys that generated artifact for both normal and check-mode runs.

## Prerequisites

Install CFEngine Build, unpinned, on Homebrew's newest Python (the
`control_node` role's `stayturgid_mac_uv_tools` also installs it unpinned, and
site-djbclark's nightly `brew-fast-upgrade` runs `uv tool upgrade --all`, so it
stays current; cfbs 5.8.1 on Python 3.15 validates and builds this project):

```bash
uv tool install --python /opt/homebrew/bin/python3 cfbs
```

CFEngine Core (for `cf-promises` policy validation) is homebrew-core's
`cfengine`, never pinned: the control node's `control_node` role installs it and
site-djbclark's nightly `brew-fast-upgrade` keeps it current, so it can run
ahead of whatever CFEngine version an individual Termux device has installed
([cfengine-update-investigation.md](../../../docs/operations/cfengine-update-investigation.md)).
(Previously the fleet was held at 3.27.1; as of 2026-12-19 both homebrew-core
and `termux/termux-packages` source track 3.29.0, while fleet-wide installed
versions remain pending live readback per `#351`.)
Validate new policy syntax against the fleet before relying on it:

```bash
brew install cfengine
```

## Build and validate

From the repository root:

```bash
just cfbs-validate
just cfbs-build
```

`cfbs-build` creates `device/termux/cfengine/out/masterfiles/`. The resulting
files retain the existing device paths:

- `stayturgid.cf`
- `cf-serverd.cf`
- `cf-runagent-wrapper.sh`

Do not run `cfbs install` or deploy this artifact as a CFEngine hub policy:
Android uses the explicitly invoked standalone files above. The Ansible
`termux_userland` role builds locally and deploys only this generated artifact.

`cf-serverd.cf` is special: the tracked source is simultaneously valid
CFEngine policy and an Ansible Jinja2 template — its `allowusers` entry is a
`{{ ... }}` expression rendered from inventory (`stayturgid_control_ssh_user`)
at deploy time, so the public repo carries no operator username. The role
deploys it with `ansible.builtin.template`; the other artifacts are copied
verbatim.

## Updating policy

1. Edit a file under `policy/`.
2. Run `just cfbs-validate` and `just cfbs-build`.
3. Inspect `out/masterfiles/` and run the normal Ansible check/deploy gate.

The project has no remote CFBS modules. That is deliberate: the deployed policy
is small, Android/Termux-specific, and must remain reproducible without pulling
an unreviewed policy framework into a recovery channel.
