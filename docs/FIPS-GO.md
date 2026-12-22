# FIPS mode: Caddy and Trivy

Caddy (TLS for every app) and Trivy (image scanner) are Go programs. Neither
project publishes a FIPS build, so AppCrane builds both from pinned sources with
the **Go Cryptographic Module** and ships them itself. No FIPS distro is needed
for these two.

## Which module, and why not v1.26.0 yet

From [go.dev/doc/security/fips140](https://go.dev/doc/security/fips140):

| Module (`GOFIPS140`) | Certificate | Go releases that link the validated copy |
|---|---|---|
| `v1.0.0` | [CMVP #5247](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5247) | Go 1.24.8+, 1.25.2+, 1.26+ |
| `v1.26.0` | [CMVP #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) | Go 1.26.12+, 1.27.5+, 1.28+ ("Previous versions of Go 1.26 and Go 1.27 include an earlier iteration") |

When this was written, the newest Go releases were 1.26.11 and 1.27.4, and the
newest `golang` images on Docker Hub were the same. Neither links the validated
copy of `v1.26.0`. So the builds use **`GOFIPS140=v1.0.0` (CMVP #5247)**, since
fips-go-v4 on `golang:1.26.12` for its security fixes. `infra/fips/check-go-fips.sh` runs first in every build and
refuses `v1.26.0` on a Go older than 1.26.12 / 1.27.5.

To move to `v1.26.0` once Go 1.26.12 (or 1.27.5) is out: change `GO_IMAGE` (tag
and digest) and `GOFIPS140` in both Dockerfiles, rebuild, and update the two
`SHA256_*` pins and `GOFIPS140` in `scripts/fips-caddy.sh`.

`GOFIPS140` freezes the module and turns FIPS mode on by default: the binary
records `build GOFIPS140=v1.0.0-c2097c7c` and `build DefaultGODEBUG=fips140=on`
(`go version -m`). A `GODEBUG=fips140=off` in the process environment still
turns it off at run time, so the systemd drop-in and the Trivy image set
`GODEBUG=fips140=on` explicitly, and the status check reads the running
process's own environment.

`GODEBUG=fips140=only` is "not intended to be used in production" (go.dev). It
is not used. Measured: Caddy panics at start under it
(`panic: crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode`);
Trivy 0.74.0 scans and downloads its database under it.

## What FIPS mode changes for Caddy (measured)

Caddy 2.11.9, `GOFIPS140=v1.0.0`, `GODEBUG=fips140=on`, against `openssl s_client` (OpenSSL 3.5):

| Client offer | FIPS build | Same Caddy built without GOFIPS140 |
|---|---|---|
| TLS 1.3 AES-128-GCM / AES-256-GCM | accepted | accepted |
| TLS 1.3 CHACHA20-POLY1305 only | **refused** (handshake failure) | accepted |
| TLS 1.2 ECDHE-ECDSA-AES128-GCM | accepted | accepted |
| TLS 1.2 ECDHE-ECDSA-CHACHA20-POLY1305 only | **refused** | accepted |
| group X25519 only | **refused** | accepted |
| group P-256 only | accepted | accepted |
| group X25519MLKEM768 | accepted (Go's choice in FIPS mode) | accepted |
| TLS 1.1 | refused | refused (Caddy's minimum is 1.2) |

Every current browser offers AES-GCM and P-256, so no client should notice.

- `tls internal` (Caddy's local CA): works; root and intermediate are ECDSA P-256.
- ACME: works. A site got its certificate from Caddy's own `acme_server` over
  ACME, in FIPS mode, issued by "Caddy Local Authority - ECC Intermediate".
- `key_type ed25519`: works (Ed25519 is approved under FIPS 186-5), and the
  Ed25519 certificate was served.
- Public ACME (Let's Encrypt / ZeroSSL) was not tried from the test machine.

## Trivy (measured)

The FIPS image, run exactly as `imageScan.js` and `imageTrust/sbom.js` run
`aquasec/trivy:0.74.0` (`--read-only`, `--cap-drop=ALL`, tar mounted at
`/scan/image.tar`, cache at `/root/.cache/trivy`), with an empty cache:

- vulnerability scan: report `SchemaVersion` 2, same findings as the stock image;
- CycloneDX SBOM: `bomFormat` CycloneDX, `aquasecurity:trivy:ImageID` present;
- database download from the default registry over TLS: works;
- against a TLS server that only offers CHACHA20-POLY1305, the stock image
  completes the handshake and the FIPS image refuses it (`no shared cipher` on
  the server side).

## Building

```sh
# Caddy binary for one platform (lands at out/caddy)
docker buildx build -f infra/fips/caddy/Dockerfile --platform linux/amd64 \
  --output type=local,dest=out infra/fips

# Trivy image
docker build -f infra/fips/trivy/Dockerfile -t appcrane-trivy-fips:0.74.0 infra/fips
```

The Caddy build is reproducible: pinned Go image digest, `go.sum`, `-trimpath`,
`-buildvcs=false`, `CGO_ENABLED=0`. Two builds, one with `--no-cache`, gave the
same SHA-256 per architecture, and those are the values pinned in
`scripts/fips-caddy.sh`. The CI workflow fails when its build does not match the
pin.

Caddy is built from `infra/fips/caddy/main.go` (the same two imports xcaddy
generates for a build with no plugins, and the same build tags xcaddy v0.4.7
passes: `nobadger,nomysql,nopgx`), not with xcaddy, so `go.sum` in this
repository pins every dependency. AppCrane's Caddyfile uses only standard
modules. xcaddy does pass `GOFIPS140` through: `GOFIPS140=v1.0.0 xcaddy build
v2.11.9` produced a binary with `build GOFIPS140=v1.0.0-c2097c7c`, should a
plugin ever be needed.

Two dependencies are pinned above what Caddy v2.11.9 asks for, so that no
package from `github.com/go-jose/go-jose/v3` is built in (Dependabot
GHSA-mgcc-cww5-fp2q and two medium alerts; there is no fixed v3):
`github.com/smallstep/certificates v0.30.3-0.20261105213751-6d5a251fbe01` (the
commit Caddy's master branch pins) and `go.step.sm/crypto v0.92.0`. Released
`certificates` v0.30.2 still uses go-jose v3, and `crypto` v0.92 alone does
not build against it. `go mod why -m github.com/go-jose/go-jose/v3` must say
the main module does not need it; `go list -m all` still names v3.0.5 because
Caddy's own `go.mod` requires it, but `go.mod` and `go.sum` here do not list it
and the binary does not contain it (`go version -m`). Drop the two pins when a
Caddy release requires these versions or newer.

The Trivy image is not bit-for-bit reproducible: `apk add ca-certificates git`
takes whatever Alpine 3.24 has that day. The Trivy binary inside it is built
the same way as Caddy.

## Releasing

`.github/workflows/fips-go.yml`, on a `fips-go-v*` tag:

- builds Caddy for linux amd64 and arm64, checks each against the pin, and
  attaches `caddy-fips-2.11.9-linux-{amd64,arm64}` and `SHA256SUMS` to the
  release of that tag, with build provenance;
- builds the Trivy image for amd64 and arm64 and pushes
  `ghcr.io/<owner>/appcrane-trivy-fips:0.74.0-fips-v<N>`, with provenance; the
  run summary prints the `APPCRANE_TRIVY_IMAGE=...@sha256:...` line to use.

On a pull request touching `infra/fips` it builds both and publishes nothing.

`scripts/fips-caddy.sh` downloads from the release tag named in its
`RELEASE_TAG` (`fips-go-v3` since v2.158.10; `fips-go-v2` from v2.151.5). A new tag per Caddy dependency change: the build is reproducible (a local `docker buildx build` of the same commit gives the same bytes), so the hashes can be pinned from one architecture's CI run plus a local build, then the tag is pointed at the commit that carries them.

The `go.mod` change of v2.158.9 (go-jose v3 removed) ships in the `fips-go-v3`
binaries; v2.158.10 moved `RELEASE_TAG` and the two `SHA256_*` pins to them.
Hosts installed from `fips-go-v2` kept that binary until `fips-caddy.sh install`
was run again.

### How a pin bump reaches hosts

The AppCrane update's host step (`crane update`, the dashboard self-update and
`crane host-update`, all through `server/services/hostUpdate.js`) treats a host
as FIPS when it has the script's marker (`/var/lib/appcrane-fips/caddy.sha256`)
and `/usr/bin/caddy` is diverted to `/usr/bin/caddy.apt`. There it runs
`fips-caddy.sh pinned` from the checkout and, when the SHA-256 of
`/usr/bin/caddy` differs from the pin for its architecture, runs
`fips-caddy.sh install` as root (directly or through passwordless sudo). So a
release that moves `RELEASE_TAG` and the `SHA256_*` pins reaches a host with the
update after the one that ships it, like the rest of the host step. The result
is `current`, `upgraded` (from and to version), `failed` (with the script's
reason and whether Caddy is running) or `skipped`; `APPCRANE_SKIP_CADDY_UPGRADE=1`
skips it. A host with only one of marker and diversion, or a diversion to another
path, is left alone.

The same step reads `apt-cache policy caddy` (apt still tracks the diverted
package). When its candidate is newer than `CADDY_VERSION`, the result says
"FIPS Caddy X is pinned; Caddy Y is available from apt: AppCrane needs a new FIPS
build (fips-go tag) before this host can move" and the update logs it as a
warning. It does not fail the update.

## Installing on a host

```sh
sudo scripts/fips-caddy.sh install     # download, verify SHA-256, replace, restart
sudo scripts/fips-caddy.sh status
scripts/fips-caddy.sh pinned           # pinned version and this architecture's SHA-256
sudo scripts/fips-caddy.sh revert      # back to the apt package's binary
```

- `install` moves the package's `/usr/bin/caddy` aside with
  `dpkg-divert --local --rename --divert /usr/bin/caddy.apt`, so `apt upgrade`
  writes the package's binary to `/usr/bin/caddy.apt` and does not put a
  non-FIPS binary back (checked with `apt-get install --reinstall caddy`). On a
  host without dpkg it keeps a copy at `/usr/bin/caddy.pre-fips`.
- It writes `/etc/systemd/system/caddy.service.d/fips.conf` with
  `Environment=GODEBUG=fips140=on` and restarts Caddy (a reload would keep the
  old process, and so the old binary).
- Before it replaces the binary, the new one must `validate` the live
  `/etc/caddy/Caddyfile` as the `caddy` user with `GODEBUG=fips140=on`; a
  rejection stops before anything changes. If Caddy is not active after the
  restart, the previous binary (and the diversion, drop-in and marker as they
  were) is put back, Caddy is restarted, and the script exits non-zero saying
  whether Caddy is running.
- A second `install` with the same binary changes nothing and does not restart.
- A wrong SHA-256 stops before anything changes.
- `--binary FILE` installs a local file (air-gapped hosts), still checked
  against the pin; `--sha256` overrides the pin.
- Upgrading Caddy is a new FIPS release, not `apt upgrade`; the AppCrane update
  applies it (see "How a pin bump reaches hosts").
- Test overrides: `FIPS_CADDY_BIN`, `FIPS_CADDY_DROPIN_DIR`, `FIPS_CADDY_STATE_DIR`,
  `FIPS_CADDY_CONFIG` (Caddyfile), `FIPS_CADDY_SYSTEMCTL`, `FIPS_CADDY_SYSTEMD_RUN`.

## Checking from AppCrane

`server/services/fipsGoBinaries.js` reads the Go build information directly
from a binary (the `\xff Go buildinf:` block that `go version -m` reads), so Go
does not have to be installed on the host. `caddyFipsStatus()` takes the Caddy
that systemd is running (`MainPID`, `/proc/<pid>/exe`, `/proc/<pid>/environ`), or
the one on `PATH` when Caddy is stopped, and reports `ok` only when the binary
was built with a validated module by a Go release that links the validated
copy, and the process does not have `fips140=off`.

The `caddy adapt` / `caddy validate` calls AppCrane makes
(`caddyApply.js`) do no TLS and run without the drop-in's environment. That
does not matter for FIPS, since no key exchange happens there.
