#!/bin/sh
# Build a self-contained OpenVPN 2.6 for the macOS app bundle.
#   usage: build-openvpn.sh <arch> <out-dir> [<download-cache-dir>]
#     <arch>  arm64 | x86_64 | universal (both, merged with lipo)
# Produces <out-dir>/openvpn: statically linked against OpenSSL, LZO and LZ4,
# so it runs on a clean Mac (macOS 11+) with nothing else installed. Release
# tarballs ship a generated ./configure, so no autotools are needed.
#
# Why bundle it: OpenVPN Connect embeds its own engine and installs no
# `openvpn` binary, and the privileged service refuses user-owned copies such
# as Homebrew's (root must not run a file a user can replace).
set -eu

OPENVPN_VERSION=2.6.24
OPENVPN_SHA256=159bd402bac1dfba4aafb021bf788be6a18b2238d1214d60fdc6713a72cf1f32
OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
LZO_VERSION=2.10
LZO_SHA256=c0f892943208266f9b6543b3ae308fab6284c5c90e627931446fb49b4221a072
LZ4_VERSION=1.10.0
LZ4_SHA256=537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b

ARCH=${1:?arch (arm64, x86_64 or universal)}
OUT=${2:?output directory}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

if [ "$ARCH" = universal ]; then
  # Two architectures in parallel, then one fat binary.
  sh "$0" arm64 "$OUT/arm64" "${3:-}" &
  a=$!
  sh "$0" x86_64 "$OUT/x86_64" "${3:-}" &
  b=$!
  wait $a
  wait $b
  lipo -create "$OUT/arm64/openvpn" "$OUT/x86_64/openvpn" -output "$OUT/openvpn"
  rm -rf "$OUT/arm64" "$OUT/x86_64"
  lipo -info "$OUT/openvpn"
  exit 0
fi

case $ARCH in
  arm64) HOST=aarch64-apple-darwin; SSL_TARGET=darwin64-arm64-cc ;;
  x86_64) HOST=x86_64-apple-darwin; SSL_TARGET=darwin64-x86_64-cc ;;
  *) echo "unknown arch $ARCH" >&2; exit 2 ;;
esac

export MACOSX_DEPLOYMENT_TARGET=11.0
JOBS=$(sysctl -n hw.ncpu)
DL=${3:-$(mktemp -d)}
mkdir -p "$DL"
WORK=$(mktemp -d)
PREFIX=$WORK/prefix
trap 'rm -rf "$WORK"' EXIT

fetch() { # url file sha256
  if [ ! -f "$DL/$2" ] || [ "$(shasum -a 256 "$DL/$2" | cut -d' ' -f1)" != "$3" ]; then
    curl -fsSL --retry 3 -o "$DL/$2.part" "$1"
    mv "$DL/$2.part" "$DL/$2"
  fi
  echo "$3  $DL/$2" | shasum -a 256 -c - >/dev/null || { echo "checksum mismatch: $2" >&2; exit 1; }
  tar -xzf "$DL/$2" -C "$WORK"
}

fetch "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" \
  "openssl-$OPENSSL_VERSION.tar.gz" $OPENSSL_SHA256
fetch "https://www.oberhumer.com/opensource/lzo/download/lzo-$LZO_VERSION.tar.gz" "lzo-$LZO_VERSION.tar.gz" $LZO_SHA256
fetch "https://github.com/lz4/lz4/releases/download/v$LZ4_VERSION/lz4-$LZ4_VERSION.tar.gz" "lz4-$LZ4_VERSION.tar.gz" $LZ4_SHA256
fetch "https://github.com/OpenVPN/openvpn/releases/download/v$OPENVPN_VERSION/openvpn-$OPENVPN_VERSION.tar.gz" \
  "openvpn-$OPENVPN_VERSION.tar.gz" $OPENVPN_SHA256

CC="cc -arch $ARCH"
CFLAGS="-O2 -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
log() { echo "[openvpn $ARCH] $*"; }

log "OpenSSL $OPENSSL_VERSION"
(cd "$WORK/openssl-$OPENSSL_VERSION" &&
  ./Configure "$SSL_TARGET" no-shared no-tests no-docs no-apps no-module no-legacy \
    --prefix="$PREFIX" --libdir=lib --openssldir=/private/etc/ssl >/dev/null &&
  make -j"$JOBS" build_libs >/dev/null &&
  make install_dev >/dev/null) || exit 1

log "LZO $LZO_VERSION"
(cd "$WORK/lzo-$LZO_VERSION" &&
  CC="$CC" CFLAGS="$CFLAGS" ./configure --host="$HOST" --prefix="$PREFIX" --disable-shared --enable-static >/dev/null &&
  make -j"$JOBS" >/dev/null && make install >/dev/null) || exit 1

log "LZ4 $LZ4_VERSION"
(cd "$WORK/lz4-$LZ4_VERSION/lib" &&
  make -j"$JOBS" CC="$CC" CFLAGS="$CFLAGS" liblz4.a >/dev/null &&
  mkdir -p "$PREFIX/include" "$PREFIX/lib" &&
  cp lz4.h lz4hc.h lz4frame.h "$PREFIX/include/" && cp liblz4.a "$PREFIX/lib/") || exit 1

log "OpenVPN $OPENVPN_VERSION"
(cd "$WORK/openvpn-$OPENVPN_VERSION" &&
  CC="$CC" CFLAGS="$CFLAGS" ./configure --host="$HOST" \
    --disable-shared --disable-plugins --disable-pkcs11 --disable-plugin-auth-pam --disable-plugin-down-root \
    --enable-lzo --enable-lz4 \
    OPENSSL_CFLAGS="-I$PREFIX/include" OPENSSL_LIBS="$PREFIX/lib/libssl.a $PREFIX/lib/libcrypto.a" \
    LZO_CFLAGS="-I$PREFIX/include" LZO_LIBS="-L$PREFIX/lib -llzo2" \
    LZ4_CFLAGS="-I$PREFIX/include" LZ4_LIBS="-L$PREFIX/lib -llz4" >/dev/null ||
    { tail -40 config.log >&2; exit 1; }) || exit 1
(cd "$WORK/openvpn-$OPENVPN_VERSION" &&
  make -j"$JOBS" >/dev/null) || exit 1

cp "$WORK/openvpn-$OPENVPN_VERSION/src/openvpn/openvpn" "$OUT/openvpn"
strip -x "$OUT/openvpn"
# Must not depend on anything outside the OS (e.g. Homebrew's OpenSSL).
if otool -L "$OUT/openvpn" | tail -n +2 | grep -v -E '^\s*/(usr/lib|System/Library)/'; then
  echo "openvpn links against non-system libraries" >&2
  exit 1
fi
log "built $OUT/openvpn ($(lipo -archs "$OUT/openvpn"))"
