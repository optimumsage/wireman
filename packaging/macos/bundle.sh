#!/bin/sh
# Build Wireman.app, a .dmg and a .zip from release binaries.
#   usage: [OPENVPN_BIN=path] bundle.sh <out-dir> <release-dir> [<release-dir-2>]
# With two release dirs (e.g. aarch64 + x86_64) the binaries are merged into
# one universal app with lipo. OPENVPN_BIN (from build-openvpn.sh) is shipped
# as Contents/MacOS/openvpn; `wireman-daemon install` copies it root-owned.
set -eu
OUT=$1; shift
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
VERSION=$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2)
if [ $# -ge 2 ]; then ARCH=universal; else ARCH=$(uname -m); fi
mkdir -p "$OUT"
APP="$OUT/Wireman.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
for pair in wireman:Wireman wireman-daemon:wireman-daemon wiremanctl:wiremanctl; do
  src=${pair%%:*}; dst=${pair##*:}
  if [ $# -ge 2 ]; then
    lipo -create "$1/$src" "$2/$src" -output "$APP/Contents/MacOS/$dst"
  else
    cp "$1/$src" "$APP/Contents/MacOS/$dst"
  fi
done
if [ -n "${OPENVPN_BIN:-}" ]; then
  cp "$OPENVPN_BIN" "$APP/Contents/MacOS/openvpn"
  chmod 755 "$APP/Contents/MacOS/openvpn"
else
  echo "warning: OPENVPN_BIN not set; the app will not include OpenVPN" >&2
fi
sed "s/@VERSION@/$VERSION/g" "$HERE/Info.plist" > "$APP/Contents/Info.plist"
cp "$ROOT/assets/icons/Wireman.icns" "$APP/Contents/Resources/Wireman.icns"
cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$APP/Contents/Resources/"
# Ad-hoc signature (free). Apple Developer ID signing and notarization need a
# paid account; see README for the first-launch step this implies.
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"

BASE="Wireman-$VERSION-macos-$ARCH"
rm -f "$OUT/$BASE.zip" "$OUT/$BASE.dmg"
(cd "$OUT" && ditto -c -k --keepParent Wireman.app "$BASE.zip")
STAGE=$(mktemp -d)
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -quiet -volname "Wireman $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$OUT/$BASE.dmg"
rm -rf "$STAGE"
echo "Built $OUT/$BASE.dmg and $OUT/$BASE.zip"
