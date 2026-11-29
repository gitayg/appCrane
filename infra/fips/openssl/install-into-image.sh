#!/bin/sh
# Runs in the final stage of each infra/fips image, after /opt/appcrane-openssl
# is copied in. Puts that OpenSSL ahead of the image's own in the dynamic
# linker's cache (the image's files are left where they are), points its
# certificate directory at the image's CA store, installs openssl.cnf, then
# runs check-fips.sh so a build that would not run in FIPS mode fails here.
set -eu
PREFIX=/opt/appcrane-openssl
install -m 0644 /tmp/appcrane-fips/openssl.cnf "${PREFIX}/ssl/openssl.cnf"
install -m 0755 /tmp/appcrane-fips/check-fips.sh /usr/local/bin/appcrane-fips-check
if [ -d /etc/ssl/certs ]; then
  rmdir "${PREFIX}/ssl/certs" 2>/dev/null || rm -rf "${PREFIX}/ssl/certs"
  ln -s /etc/ssl/certs "${PREFIX}/ssl/certs"
  [ -f /etc/ssl/certs/ca-certificates.crt ] && ln -sf /etc/ssl/certs/ca-certificates.crt "${PREFIX}/ssl/cert.pem"
fi
echo "${PREFIX}/lib" > /etc/ld.so.conf.d/00-appcrane-openssl.conf
ldconfig
rm -rf /tmp/appcrane-fips
/usr/local/bin/appcrane-fips-check "$@"
