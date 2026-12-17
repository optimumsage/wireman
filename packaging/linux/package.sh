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
ROOT=$(cd "$HERE/../.." && pwd)
for d in "$ROOT"/assets/icons/hicolor/*/apps; do
  size=$(basename "$(dirname "$d")")
  for f in "$d"/*; do install -Dm644 "$f" "$STAGE/usr/share/icons/hicolor/$size/apps/$(basename "$f")"; done
done
install -Dm644 "$ROOT/LICENSE" "$STAGE/usr/share/doc/wireman/copyright"
install -Dm644 "$ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/usr/share/doc/wireman/THIRD_PARTY_NOTICES.md"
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
Maintainer: optimumsage <https://github.com/optimumsage/wireman>
Homepage: https://github.com/optimumsage/wireman
Depends: libc6, libssl3 | libssl3t64, ca-certificates, iproute2
Recommends: openvpn, nftables, policykit-1 | pkexec
Installed-Size: @SIZE@
Section: net
Priority: optional
Description: Lightweight WireGuard and OpenVPN manager
 Native, low-footprint desktop app and service to manage and run
 WireGuard and OpenVPN profiles, with split tunnelling.
CTL
  # On upgrade the service is restarted so the new daemon takes over.
  printf '#!/bin/sh\nsystemctl daemon-reload || true\nsystemctl enable wireman.service || true\nsystemctl restart wireman.service || true\ngtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true\n' > "$STAGE/DEBIAN/postinst"
  # Only stop the service on removal, not during an upgrade (postinst restarts it).
  printf '#!/bin/sh\nif [ "$1" = remove ] || [ "$1" = purge ]; then systemctl disable --now wireman.service || true; fi\n' > "$STAGE/DEBIAN/prerm"
  chmod 755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm"
  sed -i "s/@SIZE@/$(du -sk "$STAGE/usr" | cut -f1)/" "$STAGE/DEBIAN/control"
  dpkg-deb --root-owner-group --build "$STAGE" "$OUT/wireman_${VERSION}_$DEBARCH.deb"
fi
rm -rf "$STAGE"
