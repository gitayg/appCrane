# FIPS variant of the Studio agent image (infra/studio.Dockerfile): the same
# role (host for every Claude Code CLI run), with OpenSSL 3.5.9 and its FIPS
# provider (CMVP #5586) built from source and active for everything in the
# image that uses OpenSSL: Node (through OPENSSL_CONF/OPENSSL_MODULES), and git
# over https (git built here against libcurl's OpenSSL flavour; Debian's own
# git uses libcurl-gnutls, which no OpenSSL provider reaches). Build context:
# infra/fips.
#
#   docker build -t appcrane-studio-fips -f infra/fips/studio.Dockerfile infra/fips
#
# EXCEPTION, stated: the Claude Code CLI installed below is a native binary
# that does not use this image's Node or its OpenSSL, so its own TLS is outside
# the FIPS provider (docs/FIPS-IMAGES.md).
#
# Pins (multi-arch index digests):
#   node:24.22.3-bookworm-slim  sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530
#   node:22.23.5-bookworm-slim  sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
#   git 2.56.1 (kernel.org sha256sums.asc) f0b0bf89264b9bd2e1c640363e7529643989da76281600473c50745cd34a607f
# bookworm, not alpine: Debian 12 is a tested operational environment in the
# #5586 security policy; Alpine (musl) is not.
ARG NODE_BASE=node:24.22.3-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530
ARG STUDIO_IMAGE_VERSION=6

FROM ${NODE_BASE} AS openssl
COPY openssl/build-openssl.sh /tmp/build-openssl.sh
RUN sh /tmp/build-openssl.sh

FROM ${NODE_BASE} AS git
ARG GIT_VERSION=2.56.1
ARG GIT_SHA256=f0b0bf89264b9bd2e1c640363e7529643989da76281600473c50745cd34a607f
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl xz-utils libcurl4-openssl-dev libexpat1-dev zlib1g-dev \
 && mkdir /tmp/git && cd /tmp/git \
 && curl -fsSLo git.tar.xz "https://mirrors.edge.kernel.org/pub/software/scm/git/git-${GIT_VERSION}.tar.xz" \
 && echo "${GIT_SHA256}  git.tar.xz" | sha256sum -c - \
 && tar -xJf git.tar.xz && cd "git-${GIT_VERSION}" \
 && make -j"$(nproc)" prefix=/opt/git NO_TCLTK=1 NO_GETTEXT=1 NO_PYTHON=1 NO_PERL=1 NO_OPENSSL=1 NO_RUST=1 all \
 && make prefix=/opt/git NO_TCLTK=1 NO_GETTEXT=1 NO_PYTHON=1 NO_PERL=1 NO_OPENSSL=1 NO_RUST=1 install

FROM ${NODE_BASE}
ARG STUDIO_IMAGE_VERSION
LABEL appcrane.studio.version="${STUDIO_IMAGE_VERSION}" \
      dev.appcrane.fips.openssl="3.5.9" \
      dev.appcrane.fips.provider="OpenSSL FIPS Provider 3.5.9 (CMVP #5586)" \
      dev.appcrane.fips.exception="Claude Code CLI (native binary, own TLS)"
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates libcurl4 libexpat1 zlib1g \
 && rm -rf /var/lib/apt/lists/*
COPY --from=openssl /opt/appcrane-openssl /opt/appcrane-openssl
COPY --from=git /opt/git /opt/git
COPY openssl/openssl.cnf openssl/check-fips.sh /tmp/appcrane-fips/
COPY openssl/install-into-image.sh /tmp/install-into-image.sh
RUN sh /tmp/install-into-image.sh /opt/git/libexec/git-core/git-remote-https \
 && rm /tmp/install-into-image.sh
ENV PATH=/opt/git/bin:${PATH} \
    OPENSSL_CONF=/opt/appcrane-openssl/ssl/openssl.cnf \
    OPENSSL_MODULES=/opt/appcrane-openssl/lib/ossl-modules
RUN node -e "const c=require('crypto'); if (c.getFips() !== 1) throw new Error('Node is not in FIPS mode'); let md5=true; try { c.createHash('md5'); } catch (_) { md5=false; } if (md5) throw new Error('MD5 is available to Node'); console.log('node', process.version, 'openssl', process.versions.openssl, 'getFips', c.getFips())"
RUN npm install -g @anthropic-ai/claude-code
# uid/gid pinned as in infra/studio.Dockerfile: appContainer.js chowns the
# mounted transcripts to exactly this pair (STUDIO_UID/STUDIO_GID).
RUN groupadd -g 101 studio && useradd -u 100 -g studio -m -d /home/studio -s /bin/bash studio \
    && mkdir -p /home/studio/.claude /workspace \
    && chown -R studio:studio /home/studio /workspace
USER studio
