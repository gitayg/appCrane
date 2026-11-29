#!/bin/sh
# Builds OpenSSL 3.5.9 with its FIPS provider, following section 11.1 of the
# security policy for CMVP certificate #5586: the official source tarball,
# `./Configure enable-fips`, `make`, `make install`. The only Configure options
# added are install locations (--prefix, --openssldir, --libdir), so the build
# never replaces the image's own OpenSSL files. Checked: fips.so built with and
# without them is byte-identical (docs/FIPS-IMAGES.md).
#
# Runs inside the builder stage of each infra/fips image, FROM the same base
# image as the final stage, so the result links the same glibc.
set -eu

OPENSSL_VERSION=3.5.9
OPENSSL_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
PREFIX=/opt/appcrane-openssl

if command -v apt-get >/dev/null 2>&1; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential perl curl ca-certificates
fi

mkdir -p /tmp/openssl-build
cd /tmp/openssl-build
curl -fsSLo openssl.tar.gz "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz"
echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c -
tar -xzf openssl.tar.gz
cd "openssl-${OPENSSL_VERSION}"

./Configure enable-fips --prefix="${PREFIX}" --openssldir="${PREFIX}/ssl" --libdir=lib
make -j"$(nproc)"
make install_sw install_ssldirs install_fips

# The configuration lives outside the default location, so it is written the
# way section 11.1 says for that case: `openssl fipsinstall -pedantic`. This
# runs the module's self-tests; the second call checks the file it wrote.
OSSL() { LD_LIBRARY_PATH="${PREFIX}/lib" OPENSSL_CONF=/dev/null "${PREFIX}/bin/openssl" "$@"; }
OSSL fipsinstall -pedantic -module "${PREFIX}/lib/ossl-modules/fips.so" -out "${PREFIX}/ssl/fipsmodule.cnf"
OSSL fipsinstall -module "${PREFIX}/lib/ossl-modules/fips.so" -in "${PREFIX}/ssl/fipsmodule.cnf" -verify

rm -rf "${PREFIX}/include" "${PREFIX}/lib/"*.a "${PREFIX}/lib/pkgconfig" "${PREFIX}/lib/cmake" "${PREFIX}/ssl/misc" \
  "${PREFIX}/ssl/openssl.cnf.dist" "${PREFIX}/ssl/ct_log_list.cnf.dist"
