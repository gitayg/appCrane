# FIPS images: managed Postgres, MariaDB, Redis and the Studio image

AppCrane builds its own images for the managed databases and the Studio
(coder) image, each with OpenSSL 3.5.9 and the OpenSSL FIPS Provider 3.5.9
(CMVP certificate #5586). They do not need a FIPS host distribution or a paid
base image. Under `APPCRANE_FIPS=prefer` or `require`, AppCrane uses them for
new managed databases.

## What is in an image

| Image | Base (pinned by digest in the Dockerfile) | Repository | Tag |
|---|---|---|---|
| Postgres 16 | `postgres:16.16-bookworm` | `ghcr.io/<owner>/appcrane-postgres-fips` | `16.16-openssl3.5.9` |
| Postgres 17 | `postgres:17.12-bookworm` | same | `17.12-openssl3.5.9` |
| MariaDB 11.4 | `mariadb:11.4.14-noble` | `ghcr.io/<owner>/appcrane-mariadb-fips` | `11.4.14-openssl3.5.9` |
| MariaDB 12.3 | `mariadb:12.3.4-noble` | same | `12.3.4-openssl3.5.9` |
| Redis 8.10 | `redis:8.10.3-trixie` | `ghcr.io/<owner>/appcrane-redis-fips` | `8.10.3-openssl3.5.9` |

AppCrane's defaults (`FIPS_IMAGE_TAGS` in `server/services/fipsImages.js`) name each image by tag **and** the digest the first `fips-images-v1` build printed, so a re-pushed tag cannot change what a FIPS server pulls.
| Studio | `node:24.22.3-bookworm-slim` | `ghcr.io/<owner>/appcrane-studio-fips` | `node24.22.3-openssl3.5.9` |

Each image is the official image with these additions:

1. **OpenSSL 3.5.9 under `/opt/appcrane-openssl`**, built in a builder stage
   from the same base image (`infra/fips/openssl/build-openssl.sh`): the
   official tarball, checked against its published SHA-256
   (`603f5602...eb859a`), then `./Configure enable-fips`, `make`, and the
   install targets, as in section 11.1 of the #5586 security policy. The only
   added Configure options are install locations (`--prefix`, `--openssldir`,
   `--libdir`). Measured on Debian 12 arm64: `fips.so` built with and without
   them has the same SHA-256 (`10daa840...221b21dab`) and the same `module-mac`.
2. **`fipsmodule.cnf` written with `openssl fipsinstall -pedantic`**, which is
   what the policy says to run when the configuration is not in the default
   location. That command also runs the module's self-tests; the build then
   checks the file with `fipsinstall -verify`.
3. **`/opt/appcrane-openssl/ssl/openssl.cnf`** loads the `fips` and `base`
   providers only, with `default_properties = fips=yes` and
   `config_diagnostics = 1`. The default provider is not loaded, so MD5,
   ChaCha20, X25519 and scrypt are not available through OpenSSL. The file is
   the compiled-in `OPENSSLDIR` of this libcrypto, so no environment variable is
   needed for it to apply.
4. **`/etc/ld.so.conf.d/00-appcrane-openssl.conf`** puts `/opt/appcrane-openssl/lib`
   ahead of the image's own `libssl.so.3`/`libcrypto.so.3` in the linker cache.
   The image's own OpenSSL files stay where they are; the server, its client
   tools and anything else linking `libssl.so.3` resolve the 3.5.9 build.
5. **`appcrane-fips-check`** (`infra/fips/openssl/check-fips.sh`) runs at build
   time and fails the build unless the linker resolves the 3.5.9 core, the FIPS
   provider 3.5.9 is active, the default provider is not loaded, MD5 is
   refused, the SHA-256 known answer is correct, and the server binaries link
   this OpenSSL. It can be run in a container from the image.

### Why this approach

- **Augment the official image, do not rebuild the server.** The server
  binaries, entrypoints and data layout stay the official ones, which AppCrane's
  managed-database code already depends on (it runs `docker-entrypoint.sh`
  explicitly). Building MariaDB from source would take this out of upstream's
  tested build for no gain in what reaches the provider.
- **Our own 3.5.9 core, not the image's core.** The OpenSSL rule allows either.
  README-FIPS.md in 3.5.9 says: "A FIPS provider built from any validated
  version may be used together with an OpenSSL library built from any supported
  release from OpenSSL 3.0 onwards". The noble and bookworm images ship
  OpenSSL 3.0.x, and upstream support for 3.0 has ended. With a 3.5.9 core
  there is one recipe and one core version everywhere, and core and module are
  the same release, which is how the policy installs it ("The Module is
  installed as part of the OpenSSL 3.5.9 library").
- **Debian 12 and Ubuntu 24.04 bases, not Alpine.** The policy's tested Linux
  environments are Ubuntu 22.04.1 and 24.04.2 and Debian 11.5 and 12 on x86_64
  (Table 3), and it lists no vendor-affirmed environments. Alpine (musl) is not
  among them. Redis 8.10 is published only on Debian 13 (trixie) and Alpine,
  so the Redis image is on trixie, which is not a tested environment either.

### fipsinstall at image build, not at first start

The policy does not mention containers or images. Section 11.1 says the
installation from step 1 "ensures that the shared library and the configuration
file containing information about the Module (e.g., the Module checksum) are
copied to their installed locations", and that "An authorized Cryptographic
Officer is required to perform these steps on each platform where it is
intended to be used." The integrity check (an HMAC-SHA2-256 of `fips.so`
against the value in `fipsmodule.cnf`) runs every time the module loads, so a
copied file still detects a changed `fips.so`. AppCrane generates the file at
image build. If an assessor reads "each platform" as each host, the image would
need to run `fipsinstall` at container start into a writable path, and that is
not implemented. This is a policy interpretation for the deployer's assessor,
not something AppCrane can settle.

### Entropy

The policy says the module "relies on the use of an SP800-90B-compliant entropy
source outside the Module boundary". In these images that source is the host
kernel's `getrandom()`, as for any process. The images do not change it, and
the claim depends on the host.

## What the images do (measured)

These were measured on Docker Desktop (linux/arm64) with the images built from
`infra/fips`. TLS was probed from a separate non-FIPS client (Alpine OpenSSL
3.3.7, `s_client`). For a control, the same probe was run against the
upstream images.

| Probe | FIPS images (Postgres 16/17, MariaDB 11.4/12.3, Redis 8.10) | Upstream control |
|---|---|---|
| TLS 1.3 AES-256-GCM / AES-128-GCM | negotiated | negotiated |
| TLS 1.3 ChaCha20-Poly1305 | refused (alert 40) | negotiated |
| TLS 1.2 ECDHE-ECDSA-AES128-GCM-SHA256, AES256-SHA | negotiated | negotiated |
| TLS 1.2 ECDHE-ECDSA-CHACHA20-POLY1305 | refused (alert 40) | negotiated |
| TLS 1.3 group X25519 / X448 | refused (alert 40) | negotiated (MariaDB, Redis) |
| TLS 1.2 without Extended Master Secret | refused (alert 80, the `-pedantic` EMS check) | negotiated |
| TLS 1.1 | refused | refused |

Server processes map `/opt/appcrane-openssl/lib/libssl.so.3`, `libcrypto.so.3`
and `ossl-modules/fips.so` (read from `/proc/<pid>/maps`). MariaDB reports
`version_ssl_library = OpenSSL 3.5.9`.

### Postgres

- Starts. A TLS login with SCRAM works from the image's own psql and from the
  upstream `postgres:16-alpine` psql (TLSv1.3, TLS_AES_256_GCM_SHA384).
- MD5 is refused in the server process: `select md5('x')` gives
  `ERROR: could not compute MD5 hash: unsupported`, and
  `SET password_encryption='md5'; CREATE ROLE ... PASSWORD ...` gives
  `ERROR: password encryption failed: unsupported`. `password_encryption` is
  `scram-sha-256`, and AppCrane's pg_hba has `scram-sha-256` on every password
  line (`managedDbTls.js`). It has no `md5` lines.

### MariaDB

- Starts. TLS from the image's client and from upstream `mariadb:11.4` works.
- **Hashing is outside the provider.** `MD5()`, `SHA1()`, `SHA2()` and
  `PASSWORD()` all return results. MariaDB 11.4 computes them with OpenSSL's
  low-level `MD5_Init`/`SHA1_Init`/`SHA256_Init` APIs (`mysys_ssl/my_md5.cc`
  and `my_sha.inl`), which do not go through providers. That covers
  `mysql_native_password`, the plugin AppCrane's `IDENTIFIED BY` uses (checked:
  `mysql.global_priv` shows `mysql_native_password` for root and for new
  users), since it is double SHA-1. It works, but its hashing is not done by
  the FIPS module. `ed25519` also works, with MariaDB's own Ed25519 code.
  AES (`AES_ENCRYPT`, InnoDB/Aria encryption) and TLS go through EVP and the
  provider.
- Data at rest with AppCrane's key file: a key file written by
  `managedDbEncryption.wrapKeyFile` loads on the FIPS 11.4 image (legacy KDF),
  on the FIPS 12.3 image (legacy and `pbkdf2-sha256` with
  `--file-key-management-digest=sha256 --file-key-management-use-pbkdf2=600000`),
  and the test table reports `encryption_scheme = 1`. The key file has an 8-byte
  salt (the `openssl enc` format). The provider's own PBKDF2 refuses that salt
  (`openssl kdf ... PBKDF2` with an 8-byte salt: `invalid salt length`), but the
  `PKCS5_PBKDF2_HMAC` path that MariaDB and `openssl enc` use accepts it, with
  the lower-bound check off, so the derivation runs outside the approved
  parameters (SP 800-132 asks for a salt of at least 128 bits).

### Redis

- Starts with TLS. `redis-cli --tls` from the image and from upstream
  `redis:8.10-alpine` both work.
- Redis hashes ACL passwords (SHA-256) and script bodies (SHA-1) with its own
  code, not OpenSSL. TLS is the only Redis function that reaches the provider.

### AppCrane's own flows against the images

| Run | Result |
|---|---|
| `test/managed-db-strict-real.test.js` (MANAGED_DB_*_IMAGE set to the FIPS images) | 7 pass, 0 fail (run from a copy on other ports; another session's orphaned containers held the fixed ports) |
| `test/managed-db-tls-only-real.test.js` (same) | 6 pass, 0 fail (same) |
| `test/managed-db-app-login-real.test.js` (same; container seen running `appcrane-fips-test/postgres:16`) | 5 pass, 0 fail |
| `test/managed-db-redis.test.js` (same) | 32 pass, 0 fail |
| Scripted round trip under `APPCRANE_FIPS=require` with no override (resolver picks the images): provision, write, `dumpDatabase`, drop, `restoreDatabase`, read | Postgres, MariaDB and Redis restored the row or key |

## The Studio image (`infra/fips/studio.Dockerfile`)

Same role as `infra/studio.Dockerfile` (uid 100, gid 101, `~/.claude`,
`/workspace`, bash), on `node:24.22.3-bookworm-slim`.

- Node: `OPENSSL_CONF` and `OPENSSL_MODULES` are set in the image (the config
  has a `nodejs_conf` section). Measured: `node v24.22.3 openssl 3.5.9
  getFips 1`. MD5, scrypt, ChaCha20 and X25519 are refused. `https.get` and
  `npm view` work.
- git over https: Debian's `git` uses libcurl-gnutls, which no OpenSSL provider
  reaches, so the image builds git 2.56.1 (kernel.org tarball, SHA-256 pinned)
  against libcurl's OpenSSL flavour. Measured: `git clone --depth 1
  https://github.com/git/git.git` works and reports `SSL connection using
  TLSv1.3 / TLS_AES_128_GCM_SHA256`. With only ChaCha20 suites allowed, git
  fails (`failed setting cipher list`). Pointing `OPENSSL_CONF` at a
  configuration without the FIPS section makes the same command succeed, so the
  provider is what refuses it.
- **Exception: the Claude Code CLI** (2.1.332, installed as today) is
  `bin/claude.exe`, a Bun binary (`bun-v1.4.6`). It contains BoringSSL and links
  no OpenSSL (`ldd` shows libc only). Its TLS does not go through this image's
  provider.
- git's own object hashing (SHA-1DC, SHA-256) is git's code, not OpenSSL.

## How AppCrane picks the image (`server/services/fipsImages.js`)

| APPCRANE_FIPS | MANAGED_DB_<ENGINE>_IMAGE unset | MANAGED_DB_<ENGINE>_IMAGE set |
|---|---|---|
| `off` | upstream default (`postgres:16-alpine`, `mariadb:11.4`, `redis:8.10-alpine`) | the override |
| `prefer` | the AppCrane FIPS image | the override; a warning once if it is not an AppCrane FIPS image |
| `require` | the AppCrane FIPS image | the override if it is an AppCrane FIPS image, else refused with `FIPS_IMAGE_REFUSED` (409) before any container or row is created |

An image counts as an AppCrane FIPS image when its repository is
`<registry>/appcrane-<engine>-fips`. `<registry>` is
`APPCRANE_FIPS_IMAGE_REGISTRY`, a mirror of the same images, and defaults to
`ghcr.io/gitayg`. Any tag or digest is accepted. This is a naming check, not a
check of the image's contents (see below).

### Existing databases are not switched

A server or instance that already has data keeps the image it was created
with, when that image is not a FIPS image and the resolved one is.
`serverImageFor` reads the image from `managed_db_servers.image` for Postgres
and MariaDB, and from the existing container for Redis. This applies to every
recreate, including the ones AppCrane makes for a configuration change. It also
applies under `require`. Refusing there would take every app's database down on
a routine recreate, so the server keeps running and is listed as non-FIPS
(`fipsImageReport`) until it is switched on purpose.

Switching is not a container recreate, which is why it is never done
implicitly. Postgres moves from `postgres:16-alpine` (musl) to the Debian image
(glibc), and the C library defines text collation. Indexes on text columns
built under musl are not valid under glibc, so the switch is a
`pg_dumpall`/restore (or at least `REINDEX` of every text index). MariaDB 11.4
on noble to the FIPS 11.4 on noble keeps the same binaries, and Redis RDB files
are portable, but they are switched the same deliberate way. The audited switch
action is not implemented (see "Integration").

## Building and publishing

`.github/workflows/fips-images.yml`:

- tag `fips-images-v*`: builds every image for linux/amd64 and linux/arm64,
  pushes `<repo>:<tag>` and `<repo>:<tag>-<release>` to GHCR, attests build
  provenance, and prints each digest in the job summary.
- pull request (paths under `infra/fips/` it owns) and workflow_dispatch: build
  linux/amd64, run `appcrane-fips-check` in the image, publish nothing.

linux/amd64 is the architecture of the policy's tested Linux environments.
linux/arm64 images are built and are outside them.

Local build: `docker build -f infra/fips/postgres/Dockerfile infra/fips` (pass
`--build-arg BASE=<ref>` for the other version).

When the shared AppCrane FIPS provider artifact exists (the 3.5.9 provider
built by the provider workflow), the `openssl` builder stage of each Dockerfile
can become a `COPY --from=<that artifact>` of `/opt/appcrane-openssl`. A
glibc-2.36 (bookworm) build runs on noble (2.39) and trixie, so one artifact
can serve every image. Keep `install-into-image.sh` and `check-fips.sh` as they
are.

## Integration

- Settings -> Cryptography: `fipsImageReport(servers)` returns each engine's
  configured image (FIPS or not, with the refusal or warning text) and, for the
  `[{ engine, name, image }]` passed in, which running servers are non-FIPS.
  Feed it `serverStatus()` rows (`image`) and the Redis instance images.
- `fipsMode.js` / `cryptoStatus()`: list the engines whose
  `describeImage(engine).fips` is false as non-FIPS, and under `require` count
  a server kept on a non-FIPS image as outside the claim.
- The switch: set `managed_db_servers.image` to `fipsImageRef(engine)` after a
  dump and restore (Postgres) and recreate the container, behind a
  platform-admin step-up route with an audit row. Not implemented.
- After the first tagged run, replace the tags in `FIPS_IMAGE_TAGS` with the
  digests from the job summary.

## Not covered

- MariaDB's MD5/SHA-1/SHA-2 (including `mysql_native_password`) and Redis's
  ACL and script hashing run outside the provider.
- The MariaDB key file's PBKDF2 uses an 8-byte salt, outside SP 800-132.
- The security policy's CAVP entry for PBKDF lists "Iteration Count:
  1-10000". AppCrane uses 600,000 for the key file (and for user passwords).
  Check with an assessor whether that is within the approved service.
- Containers, linux/arm64, Debian 13 (Redis) and Docker Desktop are not tested
  operational environments in the policy.
- `fipsinstall` runs at image build, not on each host (see above).
- The FIPS-image check is by repository name. Running `appcrane-fips-check`
  inside the container would check the contents, and that is not wired in.
- `OPENSSL_CONF` set in a container's environment replaces the configuration
  (measured in the Studio image). AppCrane does not set it for the database
  containers; anything that passes `-e OPENSSL_CONF=` would turn FIPS mode off.
