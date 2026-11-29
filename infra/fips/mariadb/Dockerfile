# AppCrane's FIPS image for managed MariaDB: the official mariadb image with
# OpenSSL 3.5.9 and its FIPS provider (CMVP #5586) built from source and
# resolved ahead of the image's own libssl/libcrypto. Build context: infra/fips.
#
#   docker build -f infra/fips/mariadb/Dockerfile infra/fips
#   docker build -f infra/fips/mariadb/Dockerfile --build-arg BASE=<12 ref below> infra/fips
#
# Pins (multi-arch index digests):
#   mariadb:11.4.14-noble  sha256:3142de550b6cd60c30636e2b260eb2f923fe10a5675e88dc86a8ea09eacda8c5
#   mariadb:12.3.4-noble   sha256:7a6c5d2070f93bb2b233ca818e46dc5ae2f25dd655f794e5216e36dba2d114a3
# Ubuntu 24.04 (noble) is a tested operational environment in the #5586
# security policy.
ARG BASE=mariadb:11.4.14-noble@sha256:3142de550b6cd60c30636e2b260eb2f923fe10a5675e88dc86a8ea09eacda8c5

FROM ${BASE} AS openssl
COPY openssl/build-openssl.sh /tmp/build-openssl.sh
RUN sh /tmp/build-openssl.sh

FROM ${BASE}
COPY --from=openssl /opt/appcrane-openssl /opt/appcrane-openssl
COPY openssl/openssl.cnf openssl/check-fips.sh /tmp/appcrane-fips/
COPY openssl/install-into-image.sh /tmp/install-into-image.sh
RUN sh /tmp/install-into-image.sh mariadbd mariadb mariadb-dump \
 && rm /tmp/install-into-image.sh
LABEL org.opencontainers.image.title="appcrane-fips-mariadb" \
      dev.appcrane.fips.openssl="3.5.9" \
      dev.appcrane.fips.provider="OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"
