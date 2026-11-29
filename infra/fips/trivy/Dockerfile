# syntax=docker/dockerfile:1
# Trivy built with the Go Cryptographic Module (docs/FIPS-GO.md). A drop-in for
# aquasec/trivy:0.74.0 as AppCrane runs it (server/services/imageScan.js,
# imageTrust/sbom.js): ENTRYPOINT ["trivy"], runs as root, cache in
# /root/.cache/trivy, ca-certificates and git present, contrib/*.tpl at
# /contrib. Set APPCRANE_TRIVY_IMAGE to the pushed tag or digest.
#
# Build context is infra/fips (for check-go-fips.sh):
#   docker build -f infra/fips/trivy/Dockerfile infra/fips
# Build args are pinned; change them together with docs/FIPS-GO.md.
# GOFIPS140=v1.0.0 is CMVP #5247 and links its validated copy from Go 1.26.
# GOFIPS140=v1.26.0 is CMVP #5581 only from Go 1.26.12 / 1.27.5 / 1.28; on an
# earlier Go the build below refuses it (that Go has an earlier iteration).

ARG GO_IMAGE=golang:1.26.11@sha256:6e59e17a20f13c102e49d82dffab66d41cffe6c266b225d82794328aea859ab5
ARG BASE_IMAGE=alpine:3.24.1@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b

FROM ${GO_IMAGE} AS build
ARG TRIVY_VERSION=0.74.0
ARG TRIVY_COMMIT=e1fd17a0ea4a8cf24bc4b4dd7e2cfbf4bb31b994
ARG GOFIPS140=v1.0.0
COPY check-go-fips.sh /usr/local/bin/check-go-fips.sh
RUN sh /usr/local/bin/check-go-fips.sh "$GOFIPS140"
RUN git clone --depth 1 --branch "v${TRIVY_VERSION}" https://github.com/aquasecurity/trivy.git /src \
 && test "$(git -C /src rev-parse HEAD)" = "$TRIVY_COMMIT"
WORKDIR /src
ENV CGO_ENABLED=0 GOEXPERIMENT=jsonv2 GOFLAGS=-mod=readonly
RUN go mod download && go mod verify
RUN GOFIPS140="$GOFIPS140" go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" \
      -o /out/trivy ./cmd/trivy \
 && go version -m /out/trivy | grep -E "^/out/trivy|GOFIPS140|DefaultGODEBUG" \
 && go version -m /out/trivy | grep -q "build	GOFIPS140=${GOFIPS140}"

FROM ${BASE_IMAGE}
ARG TRIVY_VERSION=0.74.0
ARG GOFIPS140=v1.0.0
RUN apk --no-cache add ca-certificates git
COPY --from=build /out/trivy /usr/local/bin/trivy
COPY --from=build /src/contrib/*.tpl contrib/
# GOFIPS140 already makes fips140=on the binary's default; setting it here as
# well makes the mode visible in `docker inspect` and in the process env.
ENV GODEBUG=fips140=on
LABEL org.opencontainers.image.title="trivy-fips" \
      org.opencontainers.image.version="${TRIVY_VERSION}" \
      org.opencontainers.image.description="Trivy ${TRIVY_VERSION} built with GOFIPS140=${GOFIPS140}" \
      org.opencontainers.image.source="https://github.com/aquasecurity/trivy"
ENTRYPOINT ["trivy"]
