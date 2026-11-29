# AppCrane's FIPS image for managed Redis: the official redis image with
# OpenSSL 3.5.9 and its FIPS provider (CMVP #5586) built from source and
# resolved ahead of the image's own libssl/libcrypto. Build context: infra/fips.
#
#   docker build -f infra/fips/redis/Dockerfile infra/fips
#
# Pin (multi-arch index digest):
#   redis:8.10.3-trixie  sha256:91cc9227bca4d2f717b1ad33d2ebba8127c16b0c2ca731dd9e6010d7629227a5
# Redis 8.10 is published on Debian 13 (trixie) and Alpine only. Neither is a
# tested operational environment in the #5586 security policy (Debian 11 and
# 12 are); trixie is the glibc one. 8.10, not 8.2-bookworm, because AppCrane's
# Redis ACL handling was measured on 8.10 (server/services/managedRedis.js).
ARG BASE=redis:8.10.3-trixie@sha256:91cc9227bca4d2f717b1ad33d2ebba8127c16b0c2ca731dd9e6010d7629227a5

FROM ${BASE} AS openssl
COPY openssl/build-openssl.sh /tmp/build-openssl.sh
RUN sh /tmp/build-openssl.sh

FROM ${BASE}
COPY --from=openssl /opt/appcrane-openssl /opt/appcrane-openssl
COPY openssl/openssl.cnf openssl/check-fips.sh /tmp/appcrane-fips/
COPY openssl/install-into-image.sh /tmp/install-into-image.sh
RUN sh /tmp/install-into-image.sh redis-server redis-cli \
 && rm /tmp/install-into-image.sh
LABEL org.opencontainers.image.title="appcrane-fips-redis" \
      dev.appcrane.fips.openssl="3.5.9" \
      dev.appcrane.fips.provider="OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"
