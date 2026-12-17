#!/bin/sh
# Create a portable tarball (and a .deb if dpkg-deb exists).  usage: package.sh <release-dir> <out-dir>
set -eu
REL=${1:-target/release}
OUT=${2:-dist}
HERE=$(dirname "$0")
VERSION=$(grep -m1 '^version' "$HERE/../../Cargo.toml" | cut -d'"' -f2)
ARCH=$(uname -m)
STAGE=$(mktemp -d)
install -Dm755 "$REL/wireman" "$STAGE/usr/bin/wireman"
install -Dm755 "$REL/wireman-daemon" "$STAGE/usr/bin/wireman-daemon"
install -Dm755 "$REL/wiremanctl" "$STAGE/usr/bin/wiremanctl"
install -Dm644 "$HERE/wireman.desktop" "$STAGE/usr/share/applications/wireman.desktop"
if [ -f "$HERE/wireman.service" ]; then
  mkdir -p "$STAGE/usr/lib/systemd/system"
  sed "s#/usr/local/bin/wireman-daemon#/usr/bin/wireman-daemon#" "$HERE/wireman.service" > "$STAGE/usr/lib/systemd/system/wireman.service"
fi
mkdir -p "$OUT"
tar -C "$STAGE" -czf "$OUT/wireman-$VERSION-linux-$ARCH.tar.gz" usr
if command -v dpkg-deb >/dev/null; then
  mkdir -p "$STAGE/DEBIAN"
  DEBARCH=$(dpkg --print-architecture)
  cat > "$STAGE/DEBIAN/control" <<CTL
Package: wireman
Version: $VERSION
Architecture: $DEBARCH
Maintainer: Wireman <noreply@wireman.invalid>
Depends: libc6, iproute2
Recommends: openvpn, nftables, wireguard-tools
Section: net
Priority: optional
Description: Lightweight WireGuard and OpenVPN manager
 Native, low-footprint desktop app and service to manage and run
 WireGuard and OpenVPN profiles, with split tunnelling.
CTL
  printf '#!/bin/sh\nsystemctl daemon-reload || true\nsystemctl enable --now wireman.service || true\n' > "$STAGE/DEBIAN/postinst"
  printf '#!/bin/sh\nsystemctl disable --now wireman.service || true\n' > "$STAGE/DEBIAN/prerm"
  chmod 755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm"
  dpkg-deb --root-owner-group --build "$STAGE" "$OUT/wireman_${VERSION}_$DEBARCH.deb"
fi
rm -rf "$STAGE"
