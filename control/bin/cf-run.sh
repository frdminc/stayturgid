#!/opt/homebrew/bin/bash
export PATH="/opt/homebrew/bin:$PATH"
# cf-run — manual SSH fallback alongside cf-runagent on fleet devices.
# cf-serverd -Ff runs on Termux :5308 (seccomp blocks fork(), mitigated by -F); cf-run is the manual SSH path for operator use when SSH is up.
# Runs cf-agent on one or more devices via SSH, bypassing cf-serverd.
#
# Usage: cf-run [HOSTS=oneui-device,stock-android-device,fireos-device] [BUNDLE=check_sshd] [CLASSES=android,linux]
#
# Default: runs all auto-repair bundles on all devices.

HOSTS="${1:-oneui-device stock-android-device fireos-device}"
BUNDLE="${BUNDLE:-stayturgid_heal}"
CLASSES="${CLASSES:-android,linux}"
CF="$HOME/.stayturgid/cfengine/stayturgid.cf"
CF_AGENT='/data/data/com.termux/files/usr/bin/cf-agent'

for host in $HOSTS; do
  echo "=== $host ==="
  ssh -o ConnectTimeout=8 -o BatchMode=yes "$host" \
    "export PATH=\"/data/data/com.termux/files/usr/bin:\$PATH\"; $CF_AGENT -Kf $CF -D $CLASSES 2>&1" |
    ggrep -E "^R:|^   error:|^   notice:" | ghead -10
  echo "---"
done
