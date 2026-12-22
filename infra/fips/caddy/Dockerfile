# syntax=docker/dockerfile:1
# Caddy built with the Go Cryptographic Module (docs/FIPS-GO.md). Stock Caddy:
# AppCrane's Caddyfile uses only standard modules (reverse_proxy, rewrite,
# header, tls incl. on_demand, log), so main.go imports modules/standard, as a
# plain xcaddy build does, with the build tags xcaddy v0.4.7 passes
# (nobadger,nomysql,nopgx: database drivers Caddy does not use). go.sum pins
# every dependency.
#
# Build context is infra/fips:
#   docker build -f infra/fips/caddy/Dockerfile --platform linux/amd64 \
#     --output type=local,dest=out infra/fips
# The binary lands at out/caddy. GOFIPS140=v1.0.0 is CMVP #5247 and links its
# validated copy from Go 1.26. GOFIPS140=v1.26.0 is CMVP #5581 only from Go
# 1.26.12 / 1.27.5 / 1.28; check-go-fips.sh refuses it on an earlier Go.

ARG GO_IMAGE=golang:1.26.11@sha256:6e59e17a20f13c102e49d82dffab66d41cffe6c266b225d82794328aea859ab5

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG GOFIPS140=v1.0.0
ARG TARGETOS=linux
ARG TARGETARCH
COPY check-go-fips.sh /usr/local/bin/check-go-fips.sh
RUN sh /usr/local/bin/check-go-fips.sh "$GOFIPS140"
WORKDIR /src
COPY caddy/go.mod caddy/go.sum caddy/main.go ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly
RUN go mod download && go mod verify
RUN GOOS="$TARGETOS" GOARCH="$TARGETARCH" GOFIPS140="$GOFIPS140" \
      go build -trimpath -buildvcs=false -tags nobadger,nomysql,nopgx -ldflags "-s -w" -o /out/caddy . \
 && go version -m /out/caddy | grep -E "^/out/caddy|caddyserver/caddy/v2	|GOFIPS140|DefaultGODEBUG|GOARCH" \
 && go version -m /out/caddy | grep -q "build	GOFIPS140=${GOFIPS140}"

FROM scratch
COPY --from=build /out/caddy /caddy
