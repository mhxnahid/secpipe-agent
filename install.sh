#!/bin/sh
# secpipe installer: downloads the .deb for this machine from GitHub Releases,
# verifies it against SHA256SUMS (and SHA256SUMS against the release signature when
# `minisign` is installed) and installs it with apt-get.
#
#   curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh | sudo sh
#
# Pin a version:   ... | sudo SECPIPE_VERSION=0.3.0 sh
# Safe to re-run: upgrades in place, keeps /etc/secpipe.
# On a fresh, unconfigured host with a terminal it then starts `secpipe configure`
# (interactive setup). Skip that with SECPIPE_CONFIGURE=0.
#
# Enroll with a secpipe server instead (no questions asked):
#   ... | sudo SECPIPE_SERVER=https://secpipe.example.com SECPIPE_ENROLL_TOKEN=spe_... sh
#   optional: SECPIPE_HOST=<name> (default: the hostname)
# Let the secpipe server upgrade the agent later (signed releases only):
#   ... | sudo SECPIPE_AUTO_UPDATE=1 ... sh
set -eu

# minisign.pub in the repository; CI checks they match
RELEASE_KEY="RWT+jGCW1X83zSHJezHUTJjiFIicahod9BRWAOCS1UX2ADlbCAhA8Aj0"

main() {
    repo="mhxnahid/secpipe-agent"

    [ "$(id -u)" -eq 0 ] || die "run as root (… | sudo sh)"
    command -v dpkg >/dev/null 2>&1 || die "dpkg not found: secpipe supports Debian/Ubuntu only"
    command -v curl >/dev/null 2>&1 || die "curl not found"

    arch=$(dpkg --print-architecture)
    case "$arch" in
        amd64 | arm64) ;;
        *) die "unsupported architecture: $arch (amd64 and arm64 only)" ;;
    esac

    if [ -n "${SECPIPE_VERSION:-}" ]; then
        ver=${SECPIPE_VERSION#v}
        base="https://github.com/$repo/releases/download/v$ver"
        deb="secpipe_${ver}_${arch}.deb"
    else
        base="https://github.com/$repo/releases/latest/download"
        deb="secpipe_${arch}.deb"
    fi

    tmp=$(mktemp -d)
    chmod 755 "$tmp"   # apt's _apt sandbox user must be able to read the .deb
    trap 'rm -rf "$tmp"' EXIT INT TERM
    cd "$tmp"

    echo "secpipe: downloading $base/$deb"
    curl -fsSL --retry 3 -o "$deb" "$base/$deb" || die "download failed: $base/$deb"
    curl -fsSL --retry 3 -o SHA256SUMS "$base/SHA256SUMS" || die "download failed: $base/SHA256SUMS"

    grep -q " \*\{0,1\}$deb\$" SHA256SUMS || die "$deb not listed in SHA256SUMS"
    sha256sum -c --ignore-missing --quiet SHA256SUMS || die "checksum mismatch for $deb, not installing"
    echo "secpipe: checksum OK"
    if command -v minisign >/dev/null 2>&1; then
        if curl -fsSL --retry 3 -o SHA256SUMS.minisig "$base/SHA256SUMS.minisig" 2>/dev/null; then
            minisign -Vqm SHA256SUMS -P "$RELEASE_KEY" || die "SHA256SUMS signature check failed, not installing"
            echo "secpipe: signature OK"
        else
            echo "secpipe: note: this release has no signature (releases before 0.5.1)"
        fi
    else
        echo "secpipe: note: apt-get install minisign to also check the release signature"
    fi

    DEBIAN_FRONTEND=noninteractive apt-get install -y -q "./$deb"

    echo
    secpipe --version
    echo "Docs: https://github.com/$repo/blob/main/docs/INSTALL.md"

    if [ "${SECPIPE_AUTO_UPDATE:-0}" = 1 ]; then
        secpipe setup auto-update || echo "secpipe: could not turn on automatic updates (needs 0.5.1 or newer)"
    fi

    if [ -n "${SECPIPE_ENROLL_TOKEN:-}" ]; then
        [ -n "${SECPIPE_SERVER:-}" ] || die "SECPIPE_ENROLL_TOKEN needs SECPIPE_SERVER (the server URL)"
        secpipe enroll --help >/dev/null 2>&1 || die "this secpipe version can't enroll; install a newer one"
        echo
        # enroll reads SECPIPE_SERVER, SECPIPE_ENROLL_TOKEN and SECPIPE_HOST from the environment
        secpipe enroll || die "enroll failed (check the URL and the token's expiry and uses)"
        if [ -d /run/systemd/system ]; then
            systemctl start --no-block secpipe-daily.service   # first report now, under the unit's limits
            echo "First report is running; the host shows up in the server's UI in a few seconds."
        fi
    elif ! secpipe configure --help >/dev/null 2>&1; then
        echo "Next: add your Sentry DSN (see docs), then run: sudo secpipe doctor && sudo secpipe test"
    elif configured; then
        echo "Existing settings kept. To change them: sudo secpipe configure"
    elif [ "${SECPIPE_CONFIGURE:-1}" != 0 ] && [ -t 1 ] && (exec </dev/tty) 2>/dev/null; then
        echo
        # stdin is this script when piped from curl, so read answers from the terminal
        secpipe configure </dev/tty || echo "secpipe: setup not finished; run it again with: sudo secpipe configure"
    else
        echo "Next: sudo secpipe configure   (interactive: Sentry, S3, checks)"
    fi
}

# A DSN, server enrollment or `secpipe configure` drop-in exists (upgrade, fleet tooling).
configured() {
    [ -e /etc/secpipe/conf.d/80-configure.toml ] && return 0
    [ -e /etc/secpipe/conf.d/05-server.toml ] && return 0
    grep -qsE '^[[:space:]]*dsn[[:space:]]*=[[:space:]]*"[^"]' /etc/secpipe/config.toml /etc/secpipe/conf.d/*.toml
}

die() {
    echo "secpipe install: $*" >&2
    exit 1
}

main "$@"
