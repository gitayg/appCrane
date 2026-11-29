# AppCrane's FIPS image for managed Postgres: the official postgres image with
# OpenSSL 3.5.9 and its FIPS provider (CMVP #5586) built from source and
# resolved ahead of the image's own libssl/libcrypto. The server binaries,
# entrypoint and data layout are the official image's. Build context: infra/fips.
#
#   docker build -f infra/fips/postgres/Dockerfile infra/fips
#   docker build -f infra/fips/postgres/Dockerfile --build-arg BASE=<17 ref below> infra/fips
#
# Pins (multi-arch index digests, read with `docker buildx imagetools inspect`):
#   postgres:16.16-bookworm  sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37
#   postgres:17.12-bookworm  sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7
# bookworm, not alpine: Debian 12 is a tested operational environment in the
# #5586 security policy; Alpine (musl) is not.
ARG BASE=postgres:16.16-bookworm@sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37

FROM ${BASE} AS openssl
COPY openssl/build-openssl.sh /tmp/build-openssl.sh
RUN sh /tmp/build-openssl.sh

FROM ${BASE}
COPY --from=openssl /opt/appcrane-openssl /opt/appcrane-openssl
COPY openssl/openssl.cnf openssl/check-fips.sh /tmp/appcrane-fips/
COPY openssl/install-into-image.sh /tmp/install-into-image.sh
RUN sh /tmp/install-into-image.sh /usr/lib/postgresql/${PG_MAJOR}/bin/postgres \
      /usr/lib/postgresql/${PG_MAJOR}/bin/psql /usr/lib/postgresql/${PG_MAJOR}/bin/pg_dump \
 && rm /tmp/install-into-image.sh
LABEL org.opencontainers.image.title="appcrane-fips-postgres" \
      dev.appcrane.fips.openssl="3.5.9" \
      dev.appcrane.fips.provider="OpenSSL FIPS Provider 3.5.9 (CMVP #5586)"
