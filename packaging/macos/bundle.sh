#!/bin/sh
# Build Wireman.app from release binaries.  usage: bundle.sh <release-dir> <out-dir>
set -eu
REL=${1:-target/release}
OUT=${2:-dist}
VERSION=$(grep -m1 '^version' "$(dirname "$0")/../../Cargo.toml" | cut -d'"' -f2)
APP="$OUT/Wireman.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$REL/wireman" "$APP/Contents/MacOS/Wireman"
cp "$REL/wireman-daemon" "$APP/Contents/MacOS/wireman-daemon"
cp "$REL/wiremanctl" "$APP/Contents/MacOS/wiremanctl"
sed "s/@VERSION@/$VERSION/g" "$(dirname "$0")/Info.plist" > "$APP/Contents/Info.plist"
# Ad-hoc sign so Gatekeeper accepts locally built bundles; CI should use a Developer ID.
codesign --force --deep --sign - "$APP" 2>/dev/null || true
(cd "$OUT" && ditto -c -k --keepParent Wireman.app "Wireman-$VERSION-macos-$(uname -m).zip")
echo "Built $APP"
