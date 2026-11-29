#!/usr/bin/env bash
# Builds the OpenSSL FIPS provider (fips.so) and the openssl command line from
# the same source tarball, following section 11.1 of the module's security
# policy, and packs them into one tarball that scripts/fips-enable.sh installs.
#
#   scripts/fips/build-provider.sh <out-dir>
#
# Runs inside a Linux build container (CI uses debian:12; see
# .github/workflows/fips-provider.yml). Needs curl, perl, make, gcc and tar.
# The source is the tarball named in the policy, checked against the SHA-256
# pinned in scripts/fips/provider.env before it is unpacked.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=provider.env
. "$HERE/provider.env"

OUT="${1:?usage: build-provider.sh <out-dir>}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

case "$(uname -m)" in
  x86_64) ARCH=x64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

SRC="openssl-${FIPS_PROVIDER_VERSION}.tar.gz"
if [[ -n "${FIPS_SOURCE_TARBALL:-}" ]]; then
  cp "$FIPS_SOURCE_TARBALL" "$SRC"
else
  curl -fsSL --retry 3 -o "$SRC" "$FIPS_SOURCE_URL"
fi
echo "${FIPS_SOURCE_SHA256}  ${SRC}" | sha256sum -c -

tar -xzf "$SRC"
cd "openssl-${FIPS_PROVIDER_VERSION}"

# A fixed timestamp keeps the build information (and so the output) the same
# from one run to the next.
export SOURCE_DATE_EPOCH="${FIPS_SOURCE_DATE_EPOCH}"

# Security policy 11.1 a.1: "./Configure enable-fips", "make", "make install".
# The default prefix (/usr/local) is kept; the install goes to a staging
# directory and is repacked below.
./Configure enable-fips
make -j"$(nproc)"
make install DESTDIR="$WORK/stage"

STAGE="$WORK/stage/usr/local"
LIBDIR="$STAGE/lib64"
[[ -d "$LIBDIR" ]] || LIBDIR="$STAGE/lib"

NAME="appcrane-fips-provider-${FIPS_PROVIDER_VERSION}-linux-${ARCH}"
PKG="$WORK/$NAME"
mkdir -p "$PKG/bin" "$PKG/lib/ossl-modules"
cp "$STAGE/bin/openssl" "$PKG/bin/openssl"
cp -L "$LIBDIR/libcrypto.so.3" "$LIBDIR/libssl.so.3" "$PKG/lib/"
cp "$LIBDIR/ossl-modules/fips.so" "$PKG/lib/ossl-modules/fips.so"
chmod 0755 "$PKG/bin/openssl" "$PKG/lib/ossl-modules/fips.so"
chmod 0644 "$PKG/lib/libcrypto.so.3" "$PKG/lib/libssl.so.3"

# Security policy 11.1 a.2: "openssl version -v".
VERSION_LINE="$(LD_LIBRARY_PATH="$PKG/lib" "$PKG/bin/openssl" version -v)"
echo "$VERSION_LINE"
case "$VERSION_LINE" in
  "OpenSSL ${FIPS_PROVIDER_VERSION} "*) ;;
  *) echo "unexpected version: $VERSION_LINE" >&2; exit 1 ;;
esac

# The provider must load and pass its own self-tests here, on the build
# machine, before it is packed. The configuration this writes is thrown away:
# fips-enable.sh runs fipsinstall again on each machine that uses it.
LD_LIBRARY_PATH="$PKG/lib" "$PKG/bin/openssl" fipsinstall -pedantic \
  -module "$PKG/lib/ossl-modules/fips.so" -out "$WORK/fipsmodule.cnf"

{
  echo "provider_version=${FIPS_PROVIDER_VERSION}"
  echo "cmvp_certificate=${FIPS_CMVP_CERT}"
  echo "source_url=${FIPS_SOURCE_URL}"
  echo "source_sha256=${FIPS_SOURCE_SHA256}"
  echo "configure=./Configure enable-fips"
  echo "arch=${ARCH}"
  echo "compiler=$(gcc --version | head -1)"
  echo "build_os=$(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "fips_so_sha256=$(sha256sum "$PKG/lib/ossl-modules/fips.so" | cut -d' ' -f1)"
} > "$PKG/BUILDINFO"
cat "$PKG/BUILDINFO"

find "$PKG" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" \
  -C "$WORK" -cf - "$NAME" | gzip -n -9 > "$OUT/$NAME.tar.gz"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
cat "$OUT/$NAME.tar.gz.sha256"
