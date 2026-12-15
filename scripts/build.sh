#!/usr/bin/env bash
# Build static secpipe binaries + .deb packages for amd64 and arm64.
# Runs entirely in Docker (cargo-zigbuild image); nothing installed on the host.
# Usage: scripts/build.sh            -> dist/secpipe_<ver>_{amd64,arm64}.deb
# Env:   DEB_MAINTAINER="Name <email>"  (Debian Maintainer field)
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${BUILD_IMAGE:-ghcr.io/rust-cross/cargo-zigbuild:latest}
MAINTAINER=${DEB_MAINTAINER:-"secpipe contributors <secpipe@localhost>"}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
mkdir -p dist

docker run --rm -v "$PWD":/src -v secpipe-cargo:/usr/local/cargo/registry -v secpipe-target:/src/target \
  -w /src -e VERSION="$VERSION" -e MAINTAINER="$MAINTAINER" "$IMAGE" bash -euo pipefail -c '
  cargo test -q --release 2>&1 | grep -E "test result|FAILED|panicked" || true
  for pair in x86_64-unknown-linux-musl:amd64 aarch64-unknown-linux-musl:arm64; do
    target=${pair%%:*}; arch=${pair##*:}
    cargo zigbuild -q --release --target "$target"
    root=$(mktemp -d)/secpipe_${VERSION}_${arch}
    install -Dm755 target/$target/release/secpipe            $root/usr/bin/secpipe
    install -Dm640 packaging/config.toml                     $root/etc/secpipe/config.toml
    install -d -m750                                          $root/etc/secpipe/conf.d
    for u in packaging/systemd/*; do install -Dm644 "$u" $root/lib/systemd/system/$(basename "$u"); done
    install -Dm644 config.example.toml                       $root/usr/share/doc/secpipe/config.example.toml
    install -Dm644 README.md                                 $root/usr/share/doc/secpipe/README.md
    install -Dm644 minisign.pub                              $root/usr/share/doc/secpipe/minisign.pub
    for d in docs/*.md; do install -Dm644 "$d" $root/usr/share/doc/secpipe/$(basename "$d"); done
    { printf "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\nUpstream-Name: secpipe\n\nFiles: *\nCopyright: 2026 mxnwire\nLicense: AGPL-3.0-only\n\nLicense: AGPL-3.0-only\n"; sed "s/^$/./; s/^/ /" LICENSE; } > $root/usr/share/doc/secpipe/copyright
    mkdir -p $root/DEBIAN
    install -m755 packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm $root/DEBIAN/
    echo /etc/secpipe/config.toml > $root/DEBIAN/conffiles
    size=$(du -sk $root --exclude=DEBIAN | cut -f1)
    cat > $root/DEBIAN/control <<CTRL
Package: secpipe
Version: $VERSION
Architecture: $arch
Maintainer: $MAINTAINER
Installed-Size: $size
Section: admin
Priority: optional
Recommends: unattended-upgrades
Description: Lightweight host security checks for Debian/Ubuntu
 Checks security updates, SSH, firewall/Docker exposure, disk and suspicious
 processes (miners, deleted/fileless binaries). Reports findings to
 Sentry and full JSON reports to S3-compatible storage. Static binary,
 runs from systemd timers with a 128 MB memory cap.
CTRL
    dpkg-deb --root-owner-group -Zxz --build $root dist/ >/dev/null
    printf "%-8s %s  (binary %s)\n" $arch dist/secpipe_${VERSION}_${arch}.deb $(du -h target/$target/release/secpipe | cut -f1)
  done'
( cd dist && shasum -a 256 secpipe_"${VERSION}"_*.deb > SHA256SUMS-"${VERSION}" && cat SHA256SUMS-"${VERSION}" )
