#!/usr/bin/env bash
# Dry-run a locally built secpipe on real hosts, under the production resource limits.
# Nothing is installed or sent: the binary goes to /root/secpipe-dev (never /tmp: the
# processes check flags executables there), runs with built-in defaults, and is removed.
#
# Usage: scripts/test-host.sh user@host [user@host …]
#        (build first: scripts/build.sh; the user must be root or have passwordless sudo)
# Env:   SECPIPE_DEB=path/to/secpipe_<ver>_<arch>.deb  (default: the dist/ .deb matching each host)
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || { echo "usage: scripts/test-host.sh user@host [user@host …]" >&2; exit 2; }
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failed=0
for host in "$@"; do
  echo "== $host"
  case $(ssh -n -o BatchMode=yes "$host" uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "unsupported architecture"; failed=1; continue ;;
  esac
  deb=${SECPIPE_DEB:-dist/secpipe_${VERSION}_${arch}.deb}
  [ -f "$deb" ] || { echo "missing $deb (run scripts/build.sh)"; failed=1; continue; }
  ar p "$deb" data.tar.xz | tar -xJO ./usr/bin/secpipe > "$work/secpipe-$arch"
  ssh -n -o BatchMode=yes "$host" 'sudo -n mkdir -p /root/secpipe-dev && sudo -n chmod 700 /root/secpipe-dev'
  ssh -o BatchMode=yes "$host" 'sudo -n tee /root/secpipe-dev/secpipe >/dev/null && sudo -n chmod 755 /root/secpipe-dev/secpipe' < "$work/secpipe-$arch"
  # shellcheck disable=SC2016  # expanded on the host
  if ssh -n -o BatchMode=yes "$host" 'set -e
      sudo -n /root/secpipe-dev/secpipe --version
      sudo -n /root/secpipe-dev/secpipe -c /dev/null run --dry-run
      sudo -n systemd-run --quiet --wait --collect -p MemoryMax=128M -p CPUQuota=50% \
        /root/secpipe-dev/secpipe -c /dev/null run --dry-run --json 2>&1 >/dev/null | grep -E "Memory peak|CPU time" || true'; then
    echo "ok: $host"
  else
    echo "FAILED: $host"; failed=1
  fi
  ssh -n -o BatchMode=yes "$host" 'sudo -n rm -rf /root/secpipe-dev' || true
done
exit $failed
