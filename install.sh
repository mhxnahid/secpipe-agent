#!/bin/sh
# secpipe installer: downloads the .deb for this machine from GitHub Releases,
# verifies it against SHA256SUMS and installs it with apt-get.
#
#   curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh | sudo sh
#
# Pin a version:   ... | sudo SECPIPE_VERSION=0.2.0 sh
# Safe to re-run: upgrades in place, keeps /etc/secpipe.
# On a fresh, unconfigured host with a terminal it then starts `secpipe configure`
# (interactive setup). Skip that with SECPIPE_CONFIGURE=0.
set -eu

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

    DEBIAN_FRONTEND=noninteractive apt-get install -y -q "./$deb"

    echo
    secpipe --version
    echo "Docs: https://github.com/$repo/blob/main/docs/INSTALL.md"

    if ! secpipe configure --help >/dev/null 2>&1; then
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

# A DSN or a `secpipe configure` drop-in already exists (e.g. an upgrade or fleet tooling).
configured() {
    [ -e /etc/secpipe/conf.d/80-configure.toml ] && return 0
    grep -qsE '^[[:space:]]*dsn[[:space:]]*=[[:space:]]*"[^"]' /etc/secpipe/config.toml /etc/secpipe/conf.d/*.toml
}

die() {
    echo "secpipe install: $*" >&2
    exit 1
}

main "$@"
