#!/bin/sh
# appcrane-fips-check [binary ...]
# Exits non-zero unless: the OpenSSL that the dynamic linker resolves is
# /opt/appcrane-openssl's 3.5.9, the FIPS provider 3.5.9 is the active
# provider, the default provider is not loaded, MD5 is refused, SHA-256 works,
# and every binary named links libssl/libcrypto from /opt/appcrane-openssl.
set -eu
PREFIX=/opt/appcrane-openssl
OSSL="${PREFIX}/bin/openssl"
fail() { echo "appcrane-fips-check: $*" >&2; exit 1; }

ldconfig -p | grep -E 'libcrypto\.so\.3 ' | head -1 | grep -q "${PREFIX}/lib/libcrypto.so.3" \
  || fail "the linker cache does not resolve libcrypto.so.3 to ${PREFIX}/lib"
"${OSSL}" version | grep -q '^OpenSSL 3\.5\.9 ' || fail "core is not 3.5.9: $("${OSSL}" version)"
providers=$("${OSSL}" list -providers -verbose)
echo "${providers}" | grep -A3 '^  fips$' | grep -q 'version: 3\.5\.9' || fail "fips provider 3.5.9 not active: ${providers}"
echo "${providers}" | grep -A3 '^  fips$' | grep -q 'status: active' || fail "fips provider not active"
echo "${providers}" | grep -q '^  default$' && fail "the default provider is loaded"
if printf x | "${OSSL}" dgst -md5 >/dev/null 2>&1; then fail "MD5 is available"; fi
printf abc | "${OSSL}" dgst -sha256 | grep -q ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad \
  || fail "SHA-256 known answer failed"
for bin in "$@"; do
  path=$(command -v "${bin}" 2>/dev/null || echo "${bin}")
  libs=$(ldd "${path}")
  echo "${libs}" | grep -q 'libssl\.so\.3\|libcrypto\.so\.3' || fail "${path} does not link OpenSSL 3"
  if echo "${libs}" | grep -E 'lib(ssl|crypto)\.so\.3' | grep -v "${PREFIX}/lib/" | grep -q .; then
    fail "${path} resolves OpenSSL outside ${PREFIX}: ${libs}"
  fi
done
echo "appcrane-fips-check: OK (OpenSSL 3.5.9 core, FIPS provider 3.5.9 active, MD5 refused)"
