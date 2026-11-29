# FIPS 140-3 mode

AppCrane can run with every cryptographic operation it performs itself going
through an OpenSSL FIPS provider. AppCrane does not contain a cryptographic
module of its own: FIPS 140-3 validation belongs to the OpenSSL FIPS provider
that Node is linked against, and to the modules inside Caddy, the database
images and the host OS. This page lists what AppCrane does, what the deployer
must provide, and how to check it.

AppCrane ships the OpenSSL FIPS provider its own Node process needs, so FIPS
mode for that process does not depend on the host distribution: see
"Turning it on" below. Caddy, the scanner and the database and coder images
are separate: [FIPS-GO.md](FIPS-GO.md) (Caddy and Trivy built with the Go
Cryptographic Module), [FIPS-IMAGES.md](FIPS-IMAGES.md) (the Postgres, MariaDB,
Redis and coder images with the bundled provider) and "What the deployer must
provide".

## Turning it on (any Linux, AppCrane's provider)

```bash
sudo scripts/fips-enable.sh              # install, run fipsinstall here, set the service environment, restart
sudo scripts/fips-enable.sh --verify     # check it again; changes nothing
sudo scripts/fips-enable.sh --disable    # back to the default provider (--purge also deletes /opt/appcrane/fips)
```

What it does:

1. Refuses a Node built `--shared-openssl` (RHEL and UBI `nodejs`), which
   uses the system OpenSSL and its configuration; use the RHEL path below for
   that Node, or install the official Node build (nodejs.org or NodeSource). It
   also needs a Node whose bundled OpenSSL is 3.5 or later (Node 22 and 24
   bundle 3.5.9). It checks the Node on PATH and the one AppCrane may have
   downloaded for itself (`.runtime/current`); `--node PATH` names others.
2. Gets `appcrane-fips-provider-<version>-linux-<x64|arm64>.tar.gz`: the
   release asset `fips-provider-<version>` of this repository, checked against
   the SHA-256 in `scripts/fips/provider.sha256`. `--from-source` builds it on
   this machine instead (needs gcc, make, perl), from the OpenSSL tarball the
   security policy names, checked against the SHA-256 in
   `scripts/fips/provider.env`. `--tarball FILE` uses a copy already on the
   machine (still checked).
3. Unpacks it into `/opt/appcrane/fips/<version>/` (root-owned): the
   provider `lib/ossl-modules/fips.so`, the `openssl` command line built from
   the same source, and `BUILDINFO` (source hash, compiler, the SHA-256 of
   `fips.so`).
4. Runs `openssl fipsinstall -pedantic` on this machine, which runs the
   provider's self-tests and writes `fipsmodule.cnf` (the security policy
   requires this on each platform the module is used on, and says the file
   must not be edited by hand).
5. Writes `/opt/appcrane/fips/<version>/openssl.cnf`: the `nodejs_conf`
   section Node reads, activating the fips and base providers with
   `default_properties = fips=yes`. `module =` names `fips.so` by path, so
   `OPENSSL_MODULES` is not needed. The system OpenSSL configuration is
   included first, so programs AppCrane starts (git, curl), which inherit
   `OPENSSL_CONF` and read `openssl_conf`, still get the system's settings.
6. Starts each Node with that file and requires `getFips() = 1`, MD5 refused
   and `fips.so` mapped from that directory before it touches the service.
7. Writes the drop-in `/etc/systemd/system/appcrane.service.d/fips.conf` with
   `OPENSSL_CONF` and `APPCRANE_FIPS=require` (`--mode prefer` for prefer),
   and restarts the service. `--no-systemd` prints the two variables instead.

Running it again is safe. Self-update does not change the installed provider:
the drop-in names a versioned directory that `git reset` does not touch, and a
Node upgrade keeps working as long as the new Node bundles OpenSSL 3.5 or
later. When a release pins a newer provider (`scripts/fips/provider.env`),
Settings -> Cryptography and the startup log say so; run the script again to
move to it.

Settings -> Cryptography then shows the provider version, its CMVP
certificate, the path it was loaded from (read from `/proc/self/maps`) and
whether it is AppCrane's build (its SHA-256 matches `BUILDINFO`). Under
`APPCRANE_FIPS=require`, a `fips.so` under that directory that does not match
its `BUILDINFO` stops the start.

Measured on arm64 in containers (Debian 12, Ubuntu 24.04, Rocky Linux 9, each
with Node 22.23.5 and 24.22.3 from nodejs.org): `getFips()` is 1, MD5 is
refused, the self-check passes, `APPCRANE_FIPS=require` boots and
Settings -> Cryptography reports the provider as AppCrane's 3.5.9 build; a
password sign-in verifies the PBKDF2 hash; AES-256-GCM, a TLS 1.2 and 1.3
server, HTTPS to public sites (also TLS 1.2-only, which needs Extended Master
Secret under `-pedantic`), node-saml request signing, nodemailer DKIM and
`npm ci` (what self-update runs) work. Refused under the provider: MD5,
scrypt, ChaCha20-Poly1305, X25519, RSA keys under 2048 bits, HKDF with a salt
shorter than 112 bits, and on Node 24 any HMAC key shorter than 112 bits (14
bytes), which `-pedantic` turns on (`hmac-key-check`); Node 22 accepts short
HMAC keys. A webhook secret shorter than 14 bytes therefore fails to verify
under Node 24. A `fips.so` changed by one byte stops Node at startup (its
integrity test fails); an `OPENSSL_CONF` that points at a missing file leaves
Node on the default provider, which `require` then refuses. x64 was not run
on a machine here; CI (`.github/workflows/fips-provider.yml`) builds and runs
it.

### Limits of the provider's certificate

From the security policy of certificate #5586
(https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf):

- **Entropy is outside the module.** "The Module relies on the use of an
  [SP800-90B]-compliant entropy source outside the Module boundary." The
  provider is seeded by Node's OpenSSL from the kernel (`getrandom`, OpenSSL's
  default `os` seed source). Whether that kernel source is SP 800-90B
  compliant is a property of the host, not of AppCrane: kernels of hosts in
  FIPS mode (RHEL, Ubuntu Pro FIPS) carry an entropy validation, a stock kernel
  does not. This is the one part of the Node-side claim the host still decides.
  OpenSSL's jitter entropy option (`enable-fips-jitter`) is not part of this
  build; OpenSSL's README-FIPS.md says it makes the provider non-compliant
  without its own entropy assessment and CMVP validation.
- **Tested platforms.** The policy's tested list is x86_64 (Intel and AMD)
  Ubuntu 22.04 and 24.04, Debian 11.5 and 12, FreeBSD, Windows, and macOS on
  Apple M4; it lists no vendor-affirmed platforms. Linux on arm64 and RPM
  distributions are not in it. Section 6.2 says "no operational environment
  restrictions are required for operation in the approved mode"; name the
  platform you run on in the claim.
- **Build.** The policy's steps are `./Configure enable-fips`, `make`,
  `make install`, then `openssl fipsinstall -pedantic`, performed "on each
  platform where it is intended to be used". AppCrane builds with exactly that
  Configure line on Debian 12 with gcc 12.2.0 (the compiler the policy lists
  for Debian 12), and `fipsinstall` always runs on the target. If your reading
  of the policy is that the build itself must happen on the target, use
  `--from-source`.

## What AppCrane does

| Area | Algorithm | Notes |
|---|---|---|
| Secrets at rest (env vars, tokens, keys in SQLite) | AES-256-GCM, 16-byte tag, random IV | `server/services/encryption.js` |
| Backups | AES-256-GCM | `server/services/backupCrypto.js` |
| API keys, session tokens, webhook and tenant signatures | SHA-256, HMAC-SHA256, `crypto.randomBytes` | |
| User passwords | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt, 32-byte output | Stored as `pbkdf2-sha256$<iterations>$<salt>$<hash>` (base64). 600,000 is the OWASP Password Storage Cheat Sheet figure for PBKDF2-HMAC-SHA256. Measured on an Apple M5 Max (Node 22.22.0, OpenSSL 3.6.4): about 96-140 ms per hash. |
| Legacy passwords | scrypt | Written before this change. They still verify, and are re-hashed to PBKDF2 at that user's next password sign-in. |
| Off-site backup (S3) | SigV4 (HMAC-SHA256), payload SHA-256 | DeleteObjects sends `x-amz-checksum-sha256` plus `x-amz-sdk-checksum-algorithm: SHA256` instead of `Content-MD5` |
| MariaDB data-at-rest key file | AES-256-CBC, key derived with EVP_BytesToKey/SHA-1 (default) or PBKDF2-HMAC-SHA256 (`APPCRANE_TDE_KDF=pbkdf2-sha256`) | See below |
| Database certificates (`dbPki.js`) | EC P-256, ECDSA-SHA256 | The subject/authority key identifier is SHA-1 of the public key (RFC 5280 4.2.1.2 method 1). That is an identifier, not a security function, and SHA-1 hashing is still in the OpenSSL FIPS provider. Documented exception; not changed. |
| TOTP (MFA) | HMAC-SHA1 by default (RFC 6238) | HMAC-SHA1 is still an approved HMAC. |
| Outbound TLS (SIEM) | TLS 1.2 minimum | With a FIPS provider, OpenSSL offers only approved cipher suites. |

`Math.random` appears only for timing jitter and a scratch directory suffix,
never for a secret.

### APPCRANE_FIPS

| Value | Effect |
|---|---|
| `off` (default) | Nothing is checked. |
| `prefer` | AppCrane starts either way and logs a warning when the FIPS provider is not active or the self-check fails. |
| `require` | AppCrane refuses to start unless `crypto.getFips()` returns 1 and the self-check passes. App containers under gVisor are not refused (see below). |

When `crypto.getFips()` is not 1, the message says what to change for the
kind of Node that is running (see "What the deployer must provide"): a Node
built `--shared-openssl` (as RHEL and UBI `nodejs` are) is told to enable FIPS
on the host and pass no flags; a Node with its bundled OpenSSL is told to set
`OPENSSL_CONF`, `OPENSSL_MODULES` and `--force-fips`.

### APPCRANE_FIPS_HOST

| Value | Effect |
|---|---|
| `report` (default) | `/proc/sys/crypto/fips_enabled` is read and shown in Settings -> Cryptography. Under `prefer` or `require`, a value other than 1 is logged as a warning at startup. It never stops AppCrane. |
| `require` | AppCrane refuses to start unless `/proc/sys/crypto/fips_enabled` reads 1. A missing file (macOS, or a kernel without FIPS support) counts as not 1. This applies whatever `APPCRANE_FIPS` is. |

`APPCRANE_FIPS=require` does not imply it, on purpose: a Node with a
self-built FIPS provider on a host that is not in FIPS mode is a valid setup
for checking AppCrane's own cryptography, and should start. The deployment
claim below needs the host in FIPS mode, so set `APPCRANE_FIPS_HOST=require`
on a deployment that makes it.

### gVisor (runsc) under FIPS

AppCrane's FIPS claim covers AppCrane's own components: the AppCrane process,
Caddy, Trivy and the managed database images. It does not cover the apps
people deploy on it. An app manages its own cryptography, whichever runtime it
runs under, so gVisor is allowed under every `APPCRANE_FIPS` value: a start
under runsc, a platform default of runsc, an app override of runsc and a plan
floor of runsc all go ahead under `require` and `prefer`. Under either value
AppCrane logs one info line per process saying that apps under gVisor manage
their own cryptography and are outside AppCrane's FIPS claim.

gVisor is the built-in platform default runtime (see the container runtime
setting), so most apps run under it. The managed database containers do not
take the app runtime policy: they start without a `--runtime` flag, so
AppCrane's FIPS database images keep running under runc. The only container
starts that read the policy are app containers (`services/docker.js`) and the
AI helper containers built for an app (`services/builder/helperSandbox.js`,
`services/appstudio/worker.js`).

One fact matters to an app that wants FIPS mode of its own: inside gVisor's
sandbox `/proc/sys/crypto/fips_enabled` does not exist (gVisor's `/proc/sys`
does not provide it). A distribution OpenSSL that reads that file to decide
whether to enter FIPS mode stays in its default mode even on a FIPS host. An
app image that relies on the kernel flag must instead configure its OpenSSL
FIPS provider explicitly (an `openssl.cnf` that activates the `fips` provider
and sets `default_properties = fips=yes`). This was read from gVisor's source
(`pkg/sentry/fsimpl/proc/tasks_sys.go`), not run.

Settings -> Cryptography lists the apps under gVisor for information. They are
not a warning and do not withhold the claim.

### APPCRANE_TRIVY_IMAGE

The image scanner and the SBOM generator run Trivy in a container, pinned by
default to `aquasec/trivy:0.74.0`. Upstream Trivy has no FIPS build; FIPS
builds come from third-party vendors, or from building Trivy with Go's
`GOFIPS140` setting. `APPCRANE_TRIVY_IMAGE` replaces the image everywhere it is
used (presence check, pull, start-up warm-up, vulnerability scan, SBOM). It
must be pinned: an explicit tag other than `latest`, or a digest. An invalid or
unpinned value makes the scanner unavailable with that reason; AppCrane does
not fall back to the upstream image. The image must accept Trivy's own command
line (`image --quiet --format json|cyclonedx --input <tar>`) and read its cache
from `/root/.cache/trivy`. Settings -> Cryptography warns while the default
upstream image is in use.

The self-check (`server/services/fipsMode.js`) runs known-answer tests for
SHA-256 (FIPS 180-2 "abc"), HMAC-SHA256 (RFC 4231 case 1), PBKDF2-HMAC-SHA256
(RFC 7914 section 11) and AES-256-GCM (GCM spec test case 14, plus a rejected
tampered tag), draws 32 random bytes, and checks that MD5 is refused. If MD5
still works, the FIPS provider is not the one answering, and `require` refuses
to start.

Settings -> Cryptography shows the mode, whether the FIPS provider is active,
the OpenSSL version and whether Node uses the system OpenSSL, the host kernel
FIPS flag, the self-check, the scanner image, the apps under gVisor (for information), what is still on
a non-approved algorithm (users with scrypt passwords, and a MariaDB key file
wrapped with SHA-1), and the components outside this process that it cannot
check.

### Passwords under a FIPS provider

The OpenSSL FIPS provider does not include scrypt. Under it, a user whose
password is still scrypt cannot sign in with it (the verify fails closed), and
an admin has to reset that password. The Cryptography card shows how many users
are affected. To avoid this, run in `prefer` mode, or without FIPS, until that
count is 0, because each user's next sign-in converts their hash.

### HMAC keys shorter than 112 bits

Under `-pedantic` the provider refuses an HMAC key shorter than 14 bytes
(`hmac-key-check`; Node 24 throws `ERR_OSSL_INVALID_KEY_LENGTH` from
`createHmac`, Node 22 does not check). A sender (GitHub, an S3 service) signs
with the exact shared key, so a short key cannot be stretched, and AppCrane
never computes that HMAC outside the provider. Every webhook secret, service
token and identity secret AppCrane creates is 32 random bytes; the GitHub App
webhook sync replaces a stored secret shorter than 16 characters. Under the
provider a short stored key is refused by name instead of a 500 or "invalid
signature": a push or GitHub App delivery gets 409
`WEBHOOK_SECRET_TOO_SHORT_FOR_FIPS` with the fix (and the delivery log shows
`secret_too_short_for_fips`), a tasks webhook is not sent
(`service_token_too_short_for_fips`), and S3 signing fails with
`S3_SECRET_TOO_SHORT_FOR_FIPS`. Saving an S3 secret under 10 characters
("AWS4" + secret is the SigV4 key) is refused in FIPS mode only; outside FIPS
every stored key keeps working. Settings -> Cryptography lists each stored key
under 14 bytes as "Rotate before enabling FIPS" (where it is, never the key),
and with `APPCRANE_FIPS=prefer` or `require` the startup log warns with counts.
An app webhook row there, and the app's GitHub settings, have a **Rotate secret** button (`POST /api/apps/:slug/webhook/rotate-secret`: new 32-byte secret, sent to the GitHub hook when AppCrane registered it, otherwise shown once to set there); the GitHub App row has **Send webhook settings to GitHub**.
Measured with Node 24.22.3 and the 3.5.9 provider in a container
(`test/fips-hmac-short-keys.test.js` runs against the real provider when
`getFips()` is 1).

### The MariaDB key file

The SHA-1 here is not a database password. It wraps the key file that MariaDB's
`file_key_management` plugin reads, in the format of `openssl enc -aes-256-cbc`.
MariaDB before 12.0 accepts only the EVP_BytesToKey/SHA-1 derivation. MariaDB
12.0 added `file_key_management_digest` and `file_key_management_use_pbkdf2`.

To move to PBKDF2-HMAC-SHA256:

1. Set `MANAGED_DB_MARIADB_IMAGE` to a MariaDB 12.x image (AppCrane refuses
   `APPCRANE_TDE_KDF=pbkdf2-sha256` with an older image tag before it touches
   the container).
2. Set `APPCRANE_TDE_KDF=pbkdf2-sha256` and restart AppCrane.
3. At the next ensure, the managed MariaDB container is recreated once. The key
   file is rewritten with PBKDF2-HMAC-SHA256 (600,000 iterations), and the
   server starts with `--file-key-management-digest=sha256
   --file-key-management-use-pbkdf2=600000`.

The 256-bit data key inside the file does not change, so no tablespace is
re-encrypted and no password or `ALTER USER` is involved. Unsetting the variable
switches back the same way. A server that has never had encryption on is not
affected.

### Managed MongoDB under FIPS

MongoDB: "FIPS mode is only available with MongoDB Enterprise edition"
(<https://www.mongodb.com/docs/manual/tutorial/configure-fips/>). The default
managed image, `mongo:8.0`, is Community and rejects the flag
(`unrecognised option '--tlsFIPSMode'`, measured).

| APPCRANE_FIPS | A new Mongo database (and a new Mongo server) |
|---|---|
| `off` | Community, as before (`MANAGED_DB_MONGO_IMAGE` or `mongo:8.0`). |
| `prefer` | MongoDB Enterprise in FIPS mode when it is set up (below); otherwise Community, with a warning in the log. |
| `require` | MongoDB Enterprise in FIPS mode when it is set up; otherwise refused with `FIPS_MONGO_COMMUNITY` (HTTP 409). The message says why and what to do, and the catalogue dialog shows it before Deploy. The MCP tool `appcrane_provision_database` returns the same text. |

**Setting it up** (Settings -> Security -> MongoDB under FIPS, platform admin,
dashboard session with step-up, audited; `PUT /api/managed-db/mongo-enterprise`):

1. **A pinned MongoDB Enterprise image**: a tag with the full version, or a
   digest, for example `mongodb/mongodb-enterprise-server:8.0.38-ubi9`. Before
   storing it, AppCrane pulls it and measures it: `mongod --version` must list
   the `enterprise` module and an 8.0.x version (the managed data is on 8.0),
   the image must have the layout AppCrane starts it with, and a throwaway
   `mongod --tlsFIPSMode` must log `FIPS 140 mode activated`. Use a **ubi9**
   tag: it ships Red Hat's OpenSSL FIPS provider (measured on 8.0.38-ubi9:
   OpenSSL 3.5.9 with "Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider"
   3.0.7). The **ubuntu2204** tags have no `fips.so` and mongod stops with
   `Failed to load OpenSSL 3 FIPS provider. OpenSSL was not compiled with FIPS
   support.`; AppCrane refuses them with `FIPS_MONGO_NO_PROVIDER`. Docker Hub
   also says the Ubuntu and ubi8 images are being deprecated.
2. **A subscription confirmation, not a product key.** MongoDB Enterprise Server
   has no licence key or activation step. The MongoDB Customer Agreement
   (<https://www.mongodb.com/legal/customer-agreement>, section 2(b)) gives a
   free licence "for evaluation and development purposes" and says "You will
   not use the Software for any other purpose, including testing, quality
   assurance or production purposes without purchasing a Subscription."
   AppCrane records who confirmed that the organisation's subscription covers
   this use, when, and an optional subscription or contract reference. It can
   be withdrawn; new databases are then refused under `require` again. Only a
   person in a dashboard session can give it (no API key, MCP key or agent).

**An existing Community server** is not changed when FIPS is turned on. Its
databases keep working and it still starts (refusing the start would take every
Mongo app down at the next restart without changing the data); the Cryptography
card and each app's database card list it as outside FIPS mode, and new
databases on it are refused under `require`. **Convert to Enterprise** (same
card, step-up, audited) stops it, starts the Enterprise image with
`--tlsFIPSMode` on the same data, and checks the log for `FIPS 140 mode
activated`; if that fails, it starts Community again on the same data. Measured
on Docker Desktop with a named volume: data written by `mongo:8.0` opened under
`mongodb-enterprise-server:8.0.38-ubi9` in FIPS mode, the documents and users
were there, and Community opened the data again afterwards.

What changes for apps after the move:

- **SCRAM-SHA-1 stops working.** Measured: a login that asks for it gets
  `Received authentication for mechanism SCRAM-SHA-1 which is not enabled`;
  SCRAM-SHA-256 (what current drivers negotiate by default) works, and users
  created under FIPS mode only get SCRAM-SHA-256.
- The shared server restarts once, so every app's Mongo connection drops and
  reconnects.

How the Enterprise container runs: the image runs as `mongod` (uid 1000) with
a Python entrypoint, so AppCrane starts it as root only to write the key file
and certificates and to give `mongod` the data directory (a Community server
wrote it as uid 999), then drops to `mongod` with `setpriv`. TLS stays as it
is for Community (`preferTLS`, AppCrane's CA); MongoDB does not require TLS for
FIPS mode (measured: it activates with TLS off), but AppCrane's server always
has it on. A converted server stays Enterprise if FIPS is later turned off.

**Can AppCrane's own OpenSSL 3.5.9 FIPS provider be used in the Mongo image
instead?** Not needed for the ubi9 image, which has one. OpenSSL documents that
a FIPS provider from a validated version works with libcrypto "from any
supported release from OpenSSL 3.0 onwards; provider compatibility is
maintained backward and forward"
(<https://docs.openssl.org/3.5/man7/fips_module/>), so layering it into the
ubuntu2204 image (OpenSSL 3.0.2) is possible in principle, but OpenSSL 3.0 is
no longer supported upstream and AppCrane has not measured it.

## What the deployer must provide

1. **Node running a CMVP-validated OpenSSL FIPS provider.** A stock Node build
   does not have this: `crypto.getFips()` returns 0. With the official Node
   build, `sudo scripts/fips-enable.sh` provides it (see "Turning it on"); the
   rest of this item is the alternative, distribution-provided path. There are
   two kinds of Node, and they need opposite things:
   - **RHEL or UBI `nodejs` (built `--shared-openssl`, using the system
     OpenSSL).** FIPS mode follows the host kernel (`fips=1`, set by
     `fips-mode-setup --enable` on RHEL 9). Do not pass `--enable-fips` or
     `--force-fips`: that build is patched so that either flag prints an error
     and stops option processing, and `crypto.setFips()` throws
     `ERR_CRYPTO_FIPS_SYSTEM_CONTROLLED`. Passing them breaks startup. Another
     distribution's `--shared-openssl` build uses whatever that system's OpenSSL
     configuration activates.
   - **Upstream or NodeSource Node (bundled OpenSSL), by hand** (what
     `scripts/fips-enable.sh` automates). Install a validated
     `fips.so`, generate its configuration with `openssl fipsinstall`, point
     `OPENSSL_CONF` at an OpenSSL configuration that includes it and activates
     the fips provider, point `OPENSSL_MODULES` at the directory holding
     `fips.so`, and start Node with `--force-fips` (or set
     `default_properties = fips=yes` in that configuration).

   Settings -> Cryptography shows which kind is running ("system OpenSSL").
2. **Caddy built with a validated Go cryptographic module** (Go 1.24+ built
   with `GOFIPS140`, or a vendor FIPS build; check the module's CMVP status
   before relying on it). Caddy terminates TLS for every app, and Node's
   provider does not cover it.
3. **FIPS base images** for the managed databases (Postgres, MariaDB, Redis)
   and the coder image, with their OpenSSL in FIPS mode. For MariaDB, use a
   12.x image if you want the PBKDF2 key-file derivation.
4. **Host OS in FIPS mode** (for example `fips-mode-setup --enable` on RHEL, or
   Ubuntu Pro FIPS), so the kernel and SSH use validated modules too, and the
   kernel entropy source the OpenSSL provider is seeded from is a validated one
   (see "Limits of the provider's certificate"). Set
   `APPCRANE_FIPS_HOST=require` to have AppCrane check the kernel flag at
   startup.
5. **Nothing for S3, usually.** AWS's DeleteObjects page still says, for general
   purpose buckets, that "The Content-MD5 request header is required for all
   Multi-Object Delete requests", while its directory-bucket text and request
   syntax accept `x-amz-checksum-sha256` instead. If a server answers 400 asking
   for Content-MD5, AppCrane retries with it when MD5 is available. Under FIPS,
   MD5 is not available, so AppCrane falls back to one DeleteObject call per key
   (slower retention pruning, same result).
6. **A FIPS build of Trivy**, set with `APPCRANE_TRIVY_IMAGE` (see above), or
   accept that image scanning and SBOMs run outside the claim.
7. **Nothing for gVisor.** Apps under gVisor manage their own cryptography and
   are outside the claim; the managed database containers stay on runc. See above.

### Outside the claim: no FIPS mode available

These have no FIPS mode that AppCrane can turn on. A deployment that makes the
claim names them as outside it, or replaces them.

| Component | Why |
|---|---|
| Apps under gVisor (`runsc`) | Not part of AppCrane: an app manages its own cryptography. gVisor hides `/proc/sys/crypto/fips_enabled`, so an app that wants FIPS mode configures its OpenSSL FIPS provider explicitly. Allowed under every `APPCRANE_FIPS` value. |
| Trivy (upstream `aquasec/trivy`) | No upstream FIPS build. Use `APPCRANE_TRIVY_IMAGE`. |
| Claude Code CLI (in the coder image) | Since 2.1.113 it is a native binary (`bin/claude.exe` in the npm package), and Anthropic's documentation says it "doesn't use your Node.js at runtime". A FIPS Node in the coder image therefore does not put the CLI's TLS through a FIPS provider. Which TLS library it uses is not documented. |
| Docker CE and containerd | No FIPS build. Image pulls (registry TLS) and the daemon API go through them. A vendor's FIPS container engine is the replacement. |
| MongoDB Community (managed Mongo) | Cannot run in FIPS mode; FIPS mode is a MongoDB Enterprise feature. Under `APPCRANE_FIPS=require` a new Mongo database on Community is refused; use MongoDB Enterprise (see "Managed MongoDB under FIPS"). |

### Validated modules (for naming in the claim)

Check the certificate's current status and its security policy on the NIST
CMVP site before you rely on it
(https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/<number>).

| Module | CMVP certificate |
|---|---|
| OpenSSL FIPS Provider 3.1.2 | #4985 |
| OpenSSL FIPS Provider 3.5.9 | #5586 (validated 2026-11-13) |
| Red Hat Enterprise Linux 9 OpenSSL FIPS provider | #5573 |
| Ubuntu 24.04 OpenSSL 3.0.13 | #5115 |
| Go Cryptographic Module v1.0.0 (Go `GOFIPS140`) | #5247 |
| Go Cryptographic Module v1.26.0 (Go `GOFIPS140`) | #5581 |

The OpenSSL version Node reports (`process.versions.openssl`, shown on the
card) is the library, not necessarily the FIPS provider: the provider is a
separate `fips.so` whose version is the one that has to match a certificate.
For AppCrane's provider the card shows that version; for any other provider it
shows only the path it was loaded from.

## How to verify

```bash
sudo scripts/fips-enable.sh --verify                          # AppCrane's provider: fipsinstall -verify, then each Node
export OPENSSL_CONF=/opt/appcrane/fips/3.5.9/openssl.cnf     # when checking AppCrane's provider by hand
node -p "require('crypto').getFips()"                         # 1
node -e "require('crypto').createHash('md5')"                 # must throw
cat /proc/sys/crypto/fips_enabled                             # 1 (host in FIPS mode)
APPCRANE_FIPS=require APPCRANE_FIPS_HOST=require node server/index.js   # starts; refuses otherwise
```

Then open Settings -> Cryptography. It should show: provider active, host
kernel FIPS enabled, self-check passed, MD5 refused, no warnings (a FIPS
scanner image), and nothing under "Still on a non-approved
algorithm".
Check Caddy, the images and the host with their own tools: AppCrane cannot see
them.

## The claim

Only when all of the above are true for a deployment:

> This deployment of AppCrane operates in FIPS 140-3 mode using validated
> cryptographic modules.

Name the module and its CMVP certificate number. Do not make the claim for
AppCrane as a product, for a deployment where only Node is in FIPS mode, or for
a deployment where the Cryptography card lists anything still on a legacy
algorithm. Name the components in "Outside the claim" that the deployment
still runs (for example Docker CE, or the Claude Code CLI in the coder image)
as outside it. The claim is about AppCrane's components, not the apps deployed on it, so apps under gVisor do not block it. AppCrane itself is not "FIPS validated" or "FIPS certified".
