# AppCrane — Claude Code Notes

## Distribution & updating
AppCrane is **not** published to npm (`package.json` is `private`). It's a self-hosted
app distributed from its GitHub repo — see `repository` in `package.json`
(github.com/gitayg/appCrane). Fresh install: the `install.sh` / `git clone` steps in
README.md. An existing deployment **self-updates from its own git `origin`**: a platform
admin POSTs `/api/self-update`, which runs `git fetch origin` + `git reset --hard
origin/main`, `npm install`, rebuilds the admin SPA, and restarts. So the source of truth
for any deployed box is its `git remote -v` — you don't pull from a separate distribution
channel.

`crane update` (cli/index.js) is the other path: it runs the CLI already on disk, so a
fix to it applies from the update after the one that ships it. Since v2.150.1 it applies
the Node floor before `git reset` and rebuilds better-sqlite3 when it does not load;
older CLIs need `npm rebuild better-sqlite3` by hand after a Node major change.
Since v2.159.1 an operator who is not root has its refused restart retried with
`sudo -n systemctl restart` (run `crane update` as the checkout's owner, never under sudo:
that leaves root-owned files in the checkout and in the owner's npm cache, and the dashboard's
update then fails with EACCES; since v2.170.2 `crane update` refuses it).
Since v2.166.0 both paths also patch the host after the update: Caddy from its apt
repository (validated against the live Caddyfile first; on a FIPS host, one with
`fips-caddy.sh`'s marker and its own dpkg diversion, the step runs
`scripts/fips-caddy.sh install` as root whenever `/usr/bin/caddy` is not the build the
shipped script pins, and warns when apt offers a newer Caddy than that pin, which
needs a new `fips-go` tag), Node to the newest security
release nodejs.org lists for its line, and a reboot when `/run/reboot-required` is set,
only when asked (dashboard question, or `crane update` without `--no-reboot`). As with
everything else in `crane update`, a host gets this from the update after the one that
ships it; `crane host-update` runs it at once. Since v2.151.4 it reads `appcrane.service` first: it refuses to update any checkout
other than the one the unit runs (a retired copy with `crane` still on PATH was
reset instead of the live one on 2026-12-01), and it uses the running server's own
Node binary rather than the first `node` on the shell's PATH.

Never rewrite the live better-sqlite3 addon in place. prebuild-install (tar-fs) writes
`better_sqlite3.node` with createWriteStream, which truncates and rewrites the same inode
the running server has mapped: its next query runs the other build's code (SIGSEGV on a
production server, twice, after `npm rebuild better-sqlite3` ran beside it under Node 22).
Every rebuild or install that can write it while a server runs goes through
`withAddonAside` (server/services/nativeModules.js; `crane update`'s `npm install` and
`ensureNativeModules`) or `reconcile_native` in safe-boot.sh: rename the file to
`better_sqlite3.node.<pid>.old`, rebuild, delete the aside copy once the new file loads,
put it back otherwise. `test/native-addon-swap-live.test.js` reproduces the crash in Docker; it runs only with `APPCRANE_LIVE_ADDON_SWAP=1` (one case once failed in a full parallel run, cause not yet found).
`scripts/safe-boot.sh` is the unit's ExecStart and nothing else: run by hand while
appcrane.service is active (no `INVOCATION_ID`, or another unit's) it refuses before any
apt/npm/node step; without systemctl it runs. Native probes and rebuilds use the Node the
service runs: safe-boot takes the unit's PATH (Environment=PATH, else systemd's manager
PATH, plus the directory of a node the unit runs directly) when started by hand, and
`crane update` asks the unit (ExecStart node, the running process, or
`safe-boot.sh --check-runtime`'s `node_path`). `npm rebuild` runs with that Node first on
PATH and without `npm_config_target`/`nodedir`/`runtime`/`disturl` from the caller.

## Releasing: regenerate the MCP connector catalogue
When an `appcrane_*` MCP tool is **added, renamed or removed**, or its **input schema
changes** (a new or renamed argument), two things must be regenerated before the
release is published:

1. `npm run gen:mcp-snapshot` — in this repo, re-records `server/services/mcpCatalog.snapshot.json`.
2. `npm run gen:catalog && npm run build` — in the **separate `appcrane-mcp` checkout**,
   which reparses this repo's tool definitions into the connector it ships.

Step 1 records tool names and roles only, so an argument change shows no diff there;
step 2 still matters, because the connector ships each tool's full input schema with
`additionalProperties: false` and silently refuses an argument it does not list.

Step 2 is the one that gets skipped. The connector ships an **offline** copy of the tool
catalogue so `tools/list` answers with no configuration, and the two repos share no CI —
so nothing failed when it silently fell 22 tools behind the platform (35 advertised
against 57 real). `test/mcp-catalog-sync.test.js` now fails the moment step 1 is missed,
but only the discipline written here catches step 2.

## Releasing: update the website (appcrane.dev) with every release
Every release, patch releases included, updates the separate `appcrane-website` repo
(Eleventy; a push to its `main` publishes through its deploy.yml), after the release is merged:
1. Changelog: `npm run sync:changelog -- <this repo>/release-notes.json` there. It reads release
   months from this repo's git history, so run it against a full (not shallow) clone of main, or
   older releases get the wrong month. Patch releases fold into their minor's entry.
2. Features: a user-visible feature goes onto the pages that describe that area (home
   `src/appcrane.njk`, the `appcrane-for-*` audience pages, `tech-specs.njk`), each claim
   checked against the code, not the release note alone.
3. Pictures: a new screen gets a real screenshot, taken from a throwaway local instance with
   fictional demo data in the formats the code actually writes, at 2x, saved under
   `static/screenshots/` as `<name>.webp` plus `-1280`/`-640` (or half-width) copies, with alt
   text and a "with demo data" caption. A new e-mail can be shown by rendering its real template.
4. SEO and AI search: update the touched pages' title, meta description and og/twitter text
   (`src/_includes/heads/`), add a FAQ entry in `src/_data/faq.js` (it feeds the FAQPage
   JSON-LD) and the facts in `scripts/llms-facts.mjs` (llms.txt; llms-full.txt is generated).
5. `npm test` there must pass (JSON-LD, meta length, assets, theme, links) before pushing.
The changelog page once fell 95 minor releases behind (v2.21 shown at v2.116) before this
step was written down.

## Releasing: bump a plugin's version when its files change
The `plugins/` marketplace sets an explicit `version` in each `plugin.json`, and Claude
Code ships an update only when that version changes. After changing a plugin, bump its
version, then run `npm run gen:plugin-releases`. `test/plugin-releases.test.js` fails
until you do, and the generator refuses to record a change that kept the old version.

## Data Persistence
If settings or configuration appear wiped, always check `/data` first.
AppCrane stores all persistent state (database, env vars, app configs) under the `DATA_DIR` path (default: `./data`).
Settings that "disappear" are usually still on disk — the process may have restarted pointing at a different working directory or `DATA_DIR` env var.

An app environment on a disk image (v2.149.0+) keeps its data in
`/var/lib/appcrane/disks/<slug>/<env>.img`, outside `DATA_DIR`, mounted at
`apps/<slug>/<env>/shared`. If that `shared/` looks empty and is mode 0000, the image is
not mounted: check `appcrane-app-disk.sh status <slug> <env>` before assuming data loss.
Backups and `DATA_DIR` copies do not include the image files.
The disk sweep's latest reading is in memory only (`appDisk/cache.js`); the 24 h peak per
app env is in `app_disk_peaks` (`appDisk/peaks.js`, one upsert per env per sweep), so a
burst the current value no longer shows is still in the Disk card and the soft-limit mail.

## Releasing: pick the version number from main
Run `git fetch origin && npm run version:next` (add `--minor` for a feature release,
`-- --write` to set package.json and package-lock.json once release-notes.json has the
key). Parallel branches kept claiming the same next patch; `version-guard.yml` now fails a
PR whose number is not above the current main, and fails main if a merge reuses one. Tests
need Node 24 (`.nvmrc`); `npm test` stops with one line on any other version.
`.github/workflows/test.yml` runs the full suite on every push to main and every
pull request (ubuntu-latest, Docker), split across 8 jobs: `TEST_SHARD=3/8 npm run
test:shard` runs one of them locally (`--test-shard` must come before the file list;
after it, node ignores it and runs everything). node's `--test-timeout` does not stop a
file that blocks or never exits, so `scripts/test-shard.mjs` names and stops any file still running after
15 minutes (`TEST_FILE_LIMIT_SECONDS`; look for `STUCK TEST FILE` in the job log). A test that starts containers pins
`container_runtime_default=runc` after `initDb()`: the test docker shims answer
`docker info` with no runtime list, and the built-in gVisor default refuses then.

## Releasing: FIPS artifacts have their own tags
The FIPS pieces are built by their own workflows on their own tags, not on `v*`:
`fips-provider-3.5.9` (OpenSSL FIPS provider, `.github/workflows/fips-provider.yml`),
`fips-go-v3` (Caddy and Trivy with the Go Cryptographic Module, `fips-go.yml`) and
`fips-images-v*` (Postgres, MariaDB, Redis and coder images, `fips-images.yml`).
`scripts/fips-enable.sh`, `scripts/fips-caddy.sh` and `server/services/fipsImages.js`
download from those tags, so a FIPS install fails until they are pushed. After a
tag's first run, pin what it printed: the x64 provider hash in
`scripts/fips/provider.sha256`, the Caddy hashes in `scripts/fips-caddy.sh`, the
image digests in `FIPS_IMAGE_TAGS`. See docs/FIPS.md, docs/FIPS-GO.md and
docs/FIPS-IMAGES.md.

## One-shot staged uploads (services/stageUpload.js, routes/stageUpload.js)
`appcrane_stage_upload_url` issues a token (32 random bytes, only its SHA-256 stored in
`stage_upload_tokens`, migration 345) bound to one user, one app, one filename, an exact size and
SHA-256, valid 10 minutes. `PUT /api/stage/upload` takes it ONLY from `Authorization: Bearer`, never
from the URL (any query string is refused before the token is read) and never from a custom header:
Caddy's access log writes every request header verbatim except Authorization, Cookie and
Proxy-Authorization (measured on caddy 2.11.9). It is single use, claimed by `UPDATE ... WHERE used_at
IS NULL AND expires_at > now RETURNING`, and a failed upload spends it too. The route is mounted at
'/api/stage' before both global body parsers (the body is a raw stream) and before every '/api' router
with a pathless requireAuth; `test/stage-upload-url.test.js` checks that order.

## Every e-mail uses the branded layout (server/services/mail/brandedLayout.js)
Every mail AppCrane writes has an html part from `renderBrandedEmail` (built with `esc`/`bulletList`,
a preheader, a cta to the relevant dashboard page and a "You get this because" footer), or from
`brandedFromText` when the plain text is the whole message (`textBlocks` renders it word for word:
paragraphs, `- ` lists, bold `Label:`, links). The text part stays the full message. `test/email-branded.test.js`
reads every object literal in server/ and cli/ with `subject` and `text`/`html` keys and fails on one with no
html or with html not built by those two; exemptions there, each with its reason: the transport, the queue
worker, app-written mail from `POST /api/service/email` (never branded: AppCrane did not write it).

## The app row is `req.appRow`
`requireAppAccess` and `requireAppUser` put the apps row on `req.appRow`. Never on
`req.app`: that is Express's own application handle, and `req.query`, `req.ip`,
`req.protocol` and the other request getters read settings through it, so
overwriting it made them throw downstream. `test/app-row-shadowing.test.js` fails
on any code line that reads or assigns `req.app`.

## Dual approval for production: every release path answers to it
`app_production_approval` (migration 326, `services/productionApproval.js`; its own table, because
`apps` changes only by a full rebuild, see `test/upload-source-type.test.js`). While it is
on, production changes only through a promotion request an app owner and a platform admin both
approved. `deployApp` refuses every production deploy that is not an approved promotion
(`opts.approvedPromotionId`), a rollback (`opts.rollback`), a redeploy of the live release
(`opts.releaseCheck: 'skip'`) or a container-recovery row (`auto-heal:` log), and `promoteApp`
refuses without an approved request. So a new code path that starts a production deploy or a
promote must either go through `requestPromotion` / refuse with `assertDirectProductionAllowed`,
or be a redeploy of what is already live. `test/production-release-gate.test.js` fails until
every `deployApp(` / `promoteApp(` caller is listed there with its gate or its exemption.

## The attestation report never claims a control is met
`server/services/attestation/` measures this install and signs the result as evidence for the
customer's audit. Its wording is "this install's configuration as measured at <time>"; the words in
`wording.js` FORBIDDEN_WORDS (compliant, compliance, certified, certifies, attested by, attests,
guarantee) must not appear in the JSON or the printable HTML, and `test/attestation-report.test.js`
pins that list. A CMVP number is shown only when the loaded provider's BUILDINFO records it. Every
item id needs control references in `controlRefs.js` (identifiers only, never control text). The
gVisor and egress services are read only through `attestation/isolationSource.js`, so the open-core
merge changes that one file to `getSync('gvisor' | 'egress')`.

## Licence: the 5-app limit, outside sign-in and embedding (server/services/appLimit.js, server/pro/, services/ssoLicence.js, services/embeddingLicence.js)
Every feature is free EXCEPT sign-in through an outside identity provider and embedding; a
licence lifts the app count and turns both on. Backups needed one from v2.187.0 to v2.200.0 and are
free again (v2.201.0, the owner's decision of 2026-12-26): never gate a backup path. Without a valid
licence a server may hold `FREE_APP_LIMIT` (5) rows in `apps`; `assertMayCreateApp(db)` refuses
the next with 402 `APP_LIMIT`. Call it right before every `INSERT INTO apps`, synchronously
(no `await` between check and insert), and also early, before side effects such as repo
creation. `test/app-limit-gate.test.js` fails on an insert without it; `reconcile.js` is exempt
(it re-registers apps whose containers already run). Never gate deploys, updates or restarts:
servers above the limit keep every existing app. Tests that create more than 5 apps call
`_setAppLimitForTests({ source: 'licence', limit: null })`; never add an env-var bypass.
`server/pro/index.js` keeps `has()` / `requirePro()` true for every feature except the
`LICENSED_FEATURES` (`'sso'`, v2.189.0; `'embedding'`, v2.190.0): those need a valid licence, any valid one (trial and
grace included; the licence's `features` list is not read), checked fresh by `licenceValidNow()`.
Tests of licensed features call `_setLicensedForTests(true)`; never an env-var bypass.
`'sso'` is OIDC (Google/Microsoft/Okta presets), SAML and SCIM; `services/ssoLicence.js` explains it.
Without a licence: OIDC/SAML `/start` and `/callback` redirect to `/login?sso_error|saml_error=unlicensed`
(popup: the failure page) before any IdP call; the public `/config` routes answer `enabled:false,
reason:'unlicensed'`; saving OIDC/SAML/SCIM config, the OIDC test, a SCIM token and an IT setup link's
OIDC/SAML/SCIM stage or confirm answer 402 `PRO_REQUIRED` (checked before step-up); the SCIM API
answers 402 to a valid token; `authPolicy.ssoProviderConfigured` counts no provider (raw:
`ssoProviderSaved`), so "Require SSO sign-in" is not in force and nobody is locked out; step-up
offers no IdP re-login. Saved settings are kept. Never gate AppCrane's own sign-in (password + two-factor,
API keys, forward_auth / identity headers, custom-domain auth), the SCIM group-to-app mapping (an
admin must always be able to remove access), MCP OAuth (oauth.js) or ID-JAG (it reads the saved OIDC
settings directly; a judgement call, left free). An SSO-only person gets in through paths that
already exist: an admin sets a password (`PUT /api/users/:id/password`), or an API key (for an admin
with no other admin: `crane regenerate-key --email` on the host) signs in once with "Have an API
key?" and sets one. Spawned-server tests preload `test/fixtures/licensed.mjs` (`--import`), in-process
ones call `_setLicensedForTests(true)`; `test/sso-licence.test.js` covers both sides.
`'embedding'` is three things (`services/embeddingLicence.js`): an app's own `frame_ancestors`, the
Launcher API and sign-in inside a frame. Without a licence every reader of `apps.frame_ancestors`
(caddy.js both app routes, `sleepWakeHandler.frameLikeApp`, `utils/embed.js`) goes through
`effectiveFrameAncestors`: null (the platform's same-site default applies), or `'none'` when the value
holds the opt-out, never a widening; a new reader must too. `frameAncestorsForRedirect` returns null, so
the sign-in hops keep `X-Frame-Options: SAMEORIGIN`. `GET /api/launcher` answers 402 after
`requireAuth`. A new non-empty list (`PUT /api/apps/:slug`, `appcrane_update_app`) answers 402 before
any other work; clearing, a bare `'none'` and re-sending the stored value are allowed. Free: the
platform same-site default, the dashboard's own frames, `/launch`. The Caddyfile depends on the
licence, so `PUT`/`DELETE /api/pro/licence` reload Caddy after the response and
`startEmbeddingLicenceWatch` reloads within 5 min of a lapse by time alone; a new licensed feature that
changes generated config must do the same. `test/embedding-licence.test.js` covers both sides.
Per app, "Include in backups" (`app_backup_prefs`, migration 350, no row = on; `appBackupPrefs.js`)
leaves an app out of the local and off-site backups (`exportDataArchive({ excludeApps })`,
`dumpAll({ excludeAppIds })`, `exportRepoArchives({ exclude })`) and refuses its Back up now with 409
`APP_EXCLUDED_FROM_BACKUPS`. A new backup path must pass the exclusions; safety copies ignore them.

The licence (settings key `pro_licence`, written only by `PUT /api/pro/licence`) is
`appcrane-pro-1.<base64url payload>.<base64url Ed25519 signature>`, payload
`{licensee, install_id, features, issued_at, expires_at, max_apps?, trial?}`, checked by
`server/pro/licence.js` against `LICENCE_PUBLIC_KEYS` and `installId()`: no `max_apps` means
unlimited, 14-day grace. A payload signed by a `TRIAL_PUBLIC_KEYS` key is valid only with
`trial: true` and at most 31 days between issue and expiry, with no grace: the trial private
key sits on the online trial service, so a stolen one can never yield a longer licence. Both
private keys live only with the owner (the private appcrane-pro repo issues keys and runs the
trial service); never put a private key in this repo, a test fixture or a server other than
the trial service. Tests generate throwaway pairs.

## Migrations and route checks
- test/restart-incidents-docker.test.js OOM case: on a failure, read the `recorded:`/`docker:` part of the message. `crash` rows with `oom=false` mean Docker never reported the OOM (seen with containerd on cgroup v2); fewer rows than `restarts=`+1 mean deaths the watcher never saw. The watcher waits up to `OOM_GRACE_MS` (3 s) for a late `oom` after an exit 137.
- A migration file must match `^\d{3}-[a-z0-9-]+\.sql$` (`MIGRATION_NAME_RE` in server/db.js). Anything else in server/migrations is skipped with a warning at boot; `test/migration-filenames.test.js` fails if a shipped file does not match.
- `scripts/check-route-authz.mjs --strict` (CI and the pre-commit hook): every route whose full path, mount prefix included, has `:slug`/`:appSlug`/`:app`/`:appId` needs `requireAppAccess`/`requireAppUser`/`requirePlatformAdmin` before its handler. An `:id` route whose handler SQL touches a table with `app_id`/`app_slug` needs a route-level guard or an `ID_ALLOWLIST` entry naming where the row's app is checked. Exceptions live in `ALLOWLIST`/`ID_ALLOWLIST` with a reason; stale entries fail. Since v2.158.7 it also fails on a router no mount can be traced to (mount it from server/index.js or a route file, or export it as a router variable or a local factory call) and on a route path or mount prefix it cannot read (write a literal, a file-level string constant, or an `export const` imported from a relative module); app params also include `:repo` and any `*Slug` / `*_slug` / `app_*` name.
- Live egress tests give the Docker Desktop relay a per-process name (`_setRelayNameForTests` in services/egress/container.js); never `docker rm -f crane-egress-relay` from a test.

## Runtime advisories read the release lists
`runtimeAdvisories()` (server/services/autoPatch/) also asks nodejs.org / php.net for the
line's latest security release (`runtimeReleases.js`, cached 1 h). A test that calls it
with `osvRecords` still reaches the network unless it passes `releaseFn` (e.g.
`async () => null`); a version that is not behind today will be behind after the next
security release, so a test without it fails later rather than now.

## Auto-patch eligibility and scan cadence
`classifyAdvisory()` (server/services/autoPatch/classify.js) returns `eligible` (RCE, or high/critical), `kind` and `why`. Gate on `eligible`, never on `rce`, and call an advisory RCE only when `rce` is true. Severity is the higher of `database_specific.severity` and the CVSS v3 score (Bitnami keeps the vector under `affected[].severity`); v4 vectors are not scored. Print it with `describeSeverity()`, which states both when they differ. Use `runKind(run)` for a runtime run's kind: ids alone cannot tell high severity from RCE. The fleet scan runs every 6 h (`SCAN_INTERVAL_MS`) and the digest once a day; `trivyDbFreshness.js` edits Trivy's own `metadata.json`, so re-check it when the Trivy pin changes.

## Host update and Docker (server/services/hostDocker.js)
The server process never upgrades docker.io or docker-ce: appcrane.service has Requires=docker.service, so restarting dockerd restarts AppCrane, and apt in its cgroup with it. The docker.io package never restarts dockerd itself (debconf docker.io/restart defaults to false); only `crane host-update` / `crane update` do. Never reload Docker 28.x or 29.0-29.2: a reload empties host-gateway for new containers (measured on all three production hosts on 2026-12-13, fixed with `systemctl restart docker`, which live-restore makes safe for running apps). Check a container survived with `docker top`, not `docker ps`.

## Auto-patch on apps with no production release
`services/autoPatch/sandboxOnly.js`: no live production deployment means the run ends in sandbox as `applied_sandbox`. Never record that as `applied` (it means production runs the fix) and never promote from that path. A new run status needs a table rebuild (CHECK), `RUN_STATUSES` in governance/patch.js, both mail HEADLINEs and `runStatus.ts`. Several deployments of one app and env can be `live` at once; the newest id is the running one.

## Pulling from GitHub (server/services/githubPull.js)
The saved token belongs to `repo_url` and to the person in `token_set_by`: never use it without `tokenHolderProblem()`, and clear it when the repository changes. No git setting caps a fetch (measured on git 2.54), so any fetch of outside code goes to a scratch repository watched by `fetchSizeWatch.js` and reaches the app's repository only after its checks. A pull deploys to sandbox only. `repoMoveFromRelease.js` records its tip as `repo_migrations.import_commit`; only that exact tip may be replaced by a first pull. A new encrypted column goes in `keyRotation/registry.js`, `evidencePack/secretColumns.js` and the `test/key-rotation.test.js` seed, or key rotation refuses to run. Run the tests with stdin closed (`</dev/null`); with it open, key-rotation and coder-takeover can hang.

## OS-package layers for image apps (server/services/autoPatch/packageLayer.js)
`deployments.image_ref` stays the registry digest; the container starts from the layer named by
`deployments.package_layer_id`. Any new code path that redeploys an image deployment must pass
`packageLayerId: <that row's package_layer_id ?? null>` to deployApp (rollbackApp, promoteApp and
containerRecovery do): leaving it undefined means "the app's active layer for this digest", and
null means "none". A layer is never applied to a base digest other than `base_digest`.
Deleting an app removes its layer images (`removeAppImages` in docker.js) before its base images,
while the rows still exist: the rows cascade with the app, and a base with a layer on it cannot be removed. BuildKit
refuses a custom network for RUN, so the download is a separate confined `docker run` on the
internal network and the build is `--network none`; keep it that way. The build always runs the
classic builder (`DOCKER_BUILDKIT=0`): the production hosts have no buildx (Docker 29.1.3,
measured 2026-12-14), so the Dockerfile must stay classic syntax: `COPY` the downloaded files to
/tmp/appcrane-pkglayer and remove them in the same exec-form RUN that installs, never
`RUN --mount` or `# syntax`. The fetch container keeps
CHOWN, DAC_OVERRIDE, FOWNER and FSETID (apk extracts files owned by other users) and nothing else.
Read apk versions from `/lib/apk/db/installed`: `apk info -v` prints descriptions on apk-tools 2.14.

## Auto-patch ecosystems (server/services/autoPatch/ecosystemPlan.js)
Findings use OSV's ecosystem spelling: `npm`, `Go`, `crates.io`, `PyPI`; dispatch on exactly those. Go versions in findings carry the `v` (v0.10.0) while OSV `fixed` does not: the bare form goes to OSV and the registries, the `v` form to the bump, the run row and the scan. Go and Cargo helpers run confined like the npm one; their egress allow lists live in `helperEgress.js` (proxy.golang.org + sum.golang.org, index.crates.io). npm has three bump modes: `direct`, `transitive` and `scoped` (a transitive copy whose name some package.json declares at another version; `npmProjects.js` decides by Node resolution from each declaring folder, `resolvedFrom`). In a workspace npm 11 `--package-lock-only` often keeps a locked copy whatever an override says; `verifyNpmBump` then refuses ("nothing changed"), which is the intended outcome, never a looser check. Registry requests for runtime base images go through `pinnedFetch.js`, which dials the address `makeGuardedLookup` checked; never swap it for plain `fetch`, which resolves again and reopens DNS rebinding.

## npm auto-patch: the fixed package's chain (server/services/autoPatch/npmChain.js, chainVet.js)
`verifyNpmBump` lets a lockfile entry other than the target and the declarers change, appear or
disappear only when it is in the target's chain (`targetChain`): installed entries reachable from
the target's entries (dependencies, optionalDependencies, peerDependencies, resolved as Node does
from each entry's folder) whose every dependent is the target or in the chain, the greatest such
set. Added/changed entries must be in the after lockfile's chain, removed/changed ones in the
before lockfile's, so every package that requires a moved entry, before and after, is the target
or the chain. Anything else is refused as "outside <target>'s dependencies"; a chain entry must
resolve from the public registry and is never a link; more than `MAX_CHAIN_MOVES` (25) refuses.
All bump modes and workspaces; the v2 `dependencies` tree may differ only at those keys. The worker
runs each moved version (`verdict.moved`) through `vetChain` with the same `queryOsv` and
`versionInfo` the target uses: an advisory or an unpublished version goes to a person, inside the
cooldown or an unreachable OSV/registry defers. The list is kept in `auto_patch_runs.also_moved`
(migration 344; Go and Cargo write it too) and named in the commit, note, audit row and mail.
Never loosen this to "any entry that moved": vite 8.3.4 -> 8.3.7 moves 24 chain entries, a sibling
root dependency moving is still a refusal.

## Image auto-patch (server/services/autoPatch/imageWorker.js, imageTags.js)
An image app (source_type 'image') with a fixable eligible advisory in its image scan is moved
to a newer tag of the same image: same tag style only (imageTags.js header lists the rules;
calendar vs semantic is decided by a zero-padded month, so 16.4 and 16.10 are semantic; in a calendar
version a YYYYMMDD run past the second number is patch 0, rule 6), sandbox
first. The app row's `image_ref` changes only once the move is applied; the sandbox deploy gets
the tag through `deployApp` opts.imageRef. The managed databases the sandbox container uses are
dumped before the sandbox deploy (sandbox shares production's by default), and every revert rolls
back and restores them through `runWithAppStopped`, after dumping the state it replaces. With dual
approval on and a shared database the run refuses before touching anything. Tags are listed only
through `runtimeRegistry.guardedFetch` + pinnedFetch; never plain fetch.
Owners are mailed by `imageMail.js` from `finish()`, same outcomes, recipients and per-(run, status, owner) idempotency key as `mail.js`.
Both mailers pick recipients through `autoPatch/mailRecipients.js`: the two production-failure outcomes (`rolled_back`, and `fallback` with a `production_deployment_id`) also mail every active platform admin with an e-mail, deduplicated by lower-cased address with owners first (key `...:<status>:admin:<userId>`, admin footer); every other outcome stays owner-only;
a new image run status needs its HEADLINE there and `runStatus.ts`. `fixed_json` / `remaining_json` (migration 341) are written after the sandbox rescan.

## Who owns /data and declared volumes
Every deploy chowns `/data` (and a `/data` seeded from the image) to `volumeSeeder.declaredVolumeOwner(image)`:
the image's non-root `USER` via `dbCerts.resolveImageOwner` (read from the image, never by running it), else
`MOUNT_OWNER` 1000:1000 for root or no `USER` (images that start as root and drop to a PUID rely on it). Declared
volumes use the same owner. deployer.js mkdirs `/data` early but chowns it only after the image is resolved, just
before the container starts (`chownTreeAsRoot`: host first, then a root helper container when AppCrane is not root).
Never write a literal `'1000:1000'` in deployer.js; `test/data-chown-fallback.test.js` fails on it.

## Managed database client keys when AppCrane is not root (server/services/clientKeyOwner.js)
libpq (psycopg, Ruby pg, PHP pgsql) refuses a client key with group or world bits, whoever owns it, so a 0444
`client.key` breaks every libpq app. Deploys write login files through `dbCerts.writeClientFilesForOwner`: as root
it chowns directly; otherwise it stages the key and pem, a HELPER_IMAGE container (root, CHOWN + FOWNER only, no
network, read-only rootfs, only that client directory mounted) chmods 0400 and chowns them to the image's uid:gid,
a second one running AS that uid:gid with no capabilities checks owner, 0400 and readable, and only then are they
renamed into place. Docker Desktop refuses the chown on a bind mount but shows files as owned by the reader, so the
check passes there. A failed check or missing helper image falls back to 0444 with a `WARNING:` deploy log line;
never fail the deploy for it. The directory stays AppCrane's, so renewal (rename) and removal (unlink) still work.
Never call `certs.writeClientFiles` from a deploy path (`test/managed-db-client-key-owner.test.js` checks managedDb.js).

## .env files stay out of a Crane-hosted repository (server/services/envFilePushGuard.js)
Every way code reaches a Crane-hosted repository refuses `.env*` files: MCP and coder pushes by
`refuseEnvFilePaths` (all names), `git push` and Pull from GitHub by `isSecretEnvFilePath` (templates such as
`.env.example` pass). A push is searched commit by commit in the quarantine, before any ref moves
(`checkQuarantined` in gitHttp.js), so a file added and then deleted is still refused; a pull compares only its
result with AppCrane's copy, since GitHub's old history cannot be fixed without rewriting it. Deletions and an
unchanged older `.env` pass. The server's git sets GIT_LITERAL_PATHSPECS, so a pattern needs `--no-literal-pathspecs`.

## MCP OAuth redirect URIs (server/services/oauthPolicy.js redirectUriMatches)
`/oauth/authorize` matches a `redirect_uri` against the client's registered ones exactly, except
that a registered http loopback URI (127.0.0.1, [::1], localhost) matches on any port (RFC 8252
section 7.3). localhost is included although RFC 8252 section 8.3 calls it NOT RECOMMENDED: Claude
Code's client metadata document lists `http://localhost/callback` and the CLI sends
`http://localhost:<random>/callback`. Both URIs must be in the URL parser's own spelling
(`new URL(u).href === u`), which refuses uppercase, trailing dots, 0x7f / 127.1 forms, an explicit
default port and dot segments. The token endpoint keeps comparing against the URI the authorization
request stored, exactly, port included; never use the loose match there.

## MCP connections carry the person's own limits (server/services/grantAccess.js)
The consent screen asks which apps, which level (`LEVELS`: read, sandbox, manage, full) and for how
long; migration 378 stores it on `oauth_codes` / `oauth_grants` (`app_ids` holds apps.id, never slugs).
Every reader of a grant must pass `appIds` and `level` to `effectiveScopes()` and use
`GRANT_EXPIRY_SQL`, or the limit is silently dropped. Scopes cannot say "sandbox only", so
`limitCallArgs` / `limitListed` enforce that from `SANDBOX_TOOLS` (agentKey.js): a new tool is refused to
sandbox connections until it is added there. The screen never starts on every app or on "full". A new
tool without a `slug` must honour `mcp_app_scope`; `test/oauth-grant-access.test.js` calls them all.

## Idle reclaim (services/envSleeper.js inactive_days, on by default)
An app env with no visitors for `inactive_days` (platform default 7 since migration 342; 0 off)
is stopped until the next visit wakes it. A visit is an HTTP request Caddy routes to the env,
counted in `envActivity.js noteRequest` from two sources and never both for one route: forward_auth
(`routes/identity.js`, with the signed-in user) on routes that have it, and Caddy's visits log
(`caddyVisits.js` writes the Caddyfile lines, `visitLogTail.js` reads the file, no user) on routes
without it: headless, auth-bypass paths, the isolated platform host's `legacyMachineRoute`, a custom
domain without custom_domain_auth (`sleepPolicy.caddyCountedRoutes`). A new route kind that skips
forward_auth must get `visitTag()`, or its env reads as idle. Measured on caddy:2 (2.11.9): `log_name`
sends a line ONLY to the loggers it names (so a route on a site with the redacting access log names
`appcrane_access` too), a site whose only logger is the `no_hostname` visits logger needs the
`appcrane_quiet` discard logger or its other requests go to the default logger (the journal)
unfiltered, the error logger (`bypassErrorLog`) must be emitted whenever the visits logger is, and a
logger name defined in several sites keeps only the LAST definition, so every site emits the same
block. The wake arrives at `/api/_crashed` with no session cookie (Caddy strips it), so that route is registered before every router mounted at bare `/api` with a pathless requireAuth (`test/crash-route-order.test.js`), and its answer drops X-Frame-Options for the app's own frame-ancestors (`frameLikeApp`). Being reachable unsigned, it names an app or its sleep state only to a request with Caddy's wake token (`tokenOk`); anything else gets a page with no app details. A stopped app container still runs from a bare `sha256:` image id: `buildLeftovers.js` must keep anything named `appcrane-*` or labelled `appcrane=true`, or the sweep deletes sleeping envs (it did, 2026-12-17). Lines marked `appcrane_skip` (set in handle_errors: the wake rewrite to /api/_crashed, crash
pages) are not visits; AppCrane's probes, wake probes and cron use the loopback port and never pass
Caddy. The tail adds to the in-memory counts only; the 30 s flush writes them. A line is written when its request ENDS, so `runSleeper` skips any env Caddy is still proxying a request to (`caddyUpstreams.js`, admin API `/reverse_proxy/upstreams`, matched by upstream port), and a Caddy-counted env when that API does not answer. Never count other
activity (probes, cron, MCP) as a visit. The clock is `visitClock()`: the last visit, else tracking
start, and for a Caddy-counted env never before `settings.caddy_visits_since` (first read of the
log); `decide()`, `inactivityForecast()` and `memoryEviction.js` must read it. Deploys and wakes do NOT restart it (user decision: count from visitors only). `visitBlindSpots()` (raw TCP or dual
ingress; Caddy-counted routes while `visitsMeasured()` is false: no log directory, unreadable file,
sleep off, or a Caddyfile without the logger) makes visits "unknown"; `sleepBlockers()` adds
production with enabled cron jobs, which never stops but whose visits are known. No e-mail: the note
comes from `env_sleep` (`idleReclaimNote`, `inactive_days` column) and the stop's `env-sleep` audit
row. The last visitor (`env_activity_last.last_user_id`) comes from forward_auth only, is shown only
to owners, app admins and platform admins and never for an aggregates_only app (`lastVisit.js`);
keep that when adding a reader. A custom domain without sign-in sends failures to /api/_crashed
while sleep is on (to wake); when not asleep `handleUnsignedDomainCrash` answers with the page with
no dashboard link.

## Guaranteed memory and eviction (memoryGuarantee.js, memoryGuaranteePass.js, memoryEviction.js)
An app container's `--memory-reservation` is `memoryGuarantee.startGuaranteeMb`: p95 of the env's
7 days of `metrics_history` samples x 1.25, clamped to [64 MB, half the max], only with samples on
3+ distinct UTC days (else half the max, also when `memory_usage_guarantee` is 'off'); a managed
database's is half its cap (no history exists for databases). Admission (`admitMemory`), `docker
run` in `startApp`, `envWake` (which `docker update`s the stopped container before `docker start`)
and `applyLimitsLive` must all take the number from that one function, so admission counts what the
container gets; pass `reservationMb` through rather than computing it twice. The daily pass changes
only the reservation and, for apps, the matching `--memory-swap` (`appMemorySwapMb(max, swap,
guarantee)`); never `--memory`, never a database's swap. The boot backfill keeps an existing
reservation and only matches the swap to it. A kind outside `RESERVED_KINDS` (app, db) counts at its cap.
Eviction runs only when a start is not allowed, in warn or refuse mode, and stops envs through
`envWake.sleepEnv(app, env, 'memory', ...)` (reason 'memory', `env_sleep.evicted_for` /
`no_visits_since`, migration 343), never a bare `docker stop`: only that path makes the next visit
wake it. Eligibility is Idle reclaim's (no `sleepBlockers`, awake, not busy, not the env being
started) plus 24 h idle on the sleeper's clock; oldest first, stop at fit, at most 3. Owners get the
note (`memoryEvictionNote`), not mail; platform admins get the admission mail listing each stop.
Every committed figure in admission messages, mails and the audit `committed_mb` is the total after
this start (`verdict.afterBytes`, evictions included); a before figure must say "before".

## Upload apps created on purpose stay upload apps (services/uploadConversion.js)
The boot conversion turns every `source_type='upload'` app into a Crane-hosted repository and then
refuses its bundles with 409; it was written to move apps that predate repositories (v2.76.0). An app
created as `upload` (`appcrane_create_app`, `POST /api/apps`) gets `markKeptUpload` right after its
insert, an `upload_conversions` row with status `kept_upload` that `candidateApps` skips. A new path
that creates an upload app must call it too (`test/upload-source-mcp.test.js`).

## Jobs, app errors and deploy failures (cronRuns.js, appErrors/, deployFailure.js)
All three quote what an app printed, so they are the app owner's and platform admins' (never app admins or
members), are scrubbed with `outputScrub.js scrubOutput` (keeps lines and paths; `scrubText` joins lines and cuts at
300 characters) and go by mail only to `appAlertMail.ownerEmails`. `sendAppAlert` takes the text part as `plain`.
Error detection (`appErrors/parse.js`) reads hostile text line by line: no expression with two open-ended parts
next to each other; the tests time it. `docker logs` is read from `app_error_cursors.read_to`, minus a 3 s settle;
two passes at once would count lines twice. A new deploy failure gets a rule in `deployFailure.js` RULES (first match
wins; `head: true` when it is AppCrane's own message, or a success line in the log can match) and a case in
`test/deploy-failure-explained.test.js`. A new app alert family needs an `alert_prefs` rebuild (CHECK).

## Read-only login, plain settings, building blocks (2.216.0)
`managedDbRead.js`: any new path that recreates or restores a managed database must re-apply the read login's grants (`ensureReadRole` before the restore, `applyReadLogin` after), or the dump fails on a missing role or the login reads nothing. The login always requires a client certificate. Its query output is parsed from psql/mariadb: never run a statement that did not pass `readableStatement`, and never as the app's own login.
`plainSettings.js`: a value is shown only through `isShown(row, plain)`, which repeats the credential check at every read; never trust the `not_secret` column alone. A path that copies `env_vars` rows carries the column (previews, copyApp, moveApp do).
`buildingBlocks.js`: the bundle in the row is what was approved. Approval takes the commit that was read; never build a block from the source app at use time.
`agentDoor.js`: an agent cannot add an MCP server to a running session, so its texts are steps for the person. Never tell the agent itself to connect.

## Never run `caddy validate` as root (services/caddyApply.js, hostUpdate.js)
`caddy validate` provisions every logger, creating each log file the config names. As root that file is
root-owned and Caddy, running as `caddy`, cannot open it: every reload fails until it is handed back
(flybox: 44 refused reloads, 2026-12-17 to -18, after the visits log appeared). As root, validate with
`runuser -u caddy -- caddy validate`; `caddyApply.validate` also chowns a root-owned visits log to caddy first: lstat, a plain file with one
link only, `chown -h` (the log directory is caddy's, so a link there must never get a root file chowned).

## The Manage page is the owner's and platform admins' alone (services/manageAccess.js)
Secrets (names included), deploy logs, the health check and every other per-app setting. `requireAppAccess`, `requireAppUser`
and `callTool` refuse app admins and members on everything not in `MEMBER_ROUTES` / `MEMBER_TOOLS`, so a new per-app route or
tool is closed until listed there; list one only when somebody who is not the owner needs it outside the Manage page, and keep
its answer free of secret names, log text and health detail. The guard reads `req.route.path`, never the URL. `requireAppMember`
(membership only) is for git over HTTPS. A row of `deployments` goes out through `deploymentFor(user, app, row)`, an audit row's
detail through `auditDetailFor` (services/secretNames.js). `MAX_ROLES` in permissions.js keeps the role matrix from granting a
Manage permission below owner. `test/manage-owner-only.test.js` asks every guarded route and app tool as an app admin and a member.
Reading an app's code (git fetch, Ask, plans and job output, anything that quotes source) is owner and platform admin only too.
A platform admin reaching an app's own data is made a member by `ensureAppMembership` (services/platformAdminAccess.js), with its
audit row, never refused and never let in silently; under View as it adds nobody.

## What AppCrane reads before it trusts it (v2.197.0)
The global JSON parser is `middleware/jsonBody.js`: `inflate: false`, 1 MB, and 50 MB only with a live credential
(any new credential type must be added to `hasLiveCredential`, or its large uploads get 413). A probe of a hosted
app goes through `fetchAppProbe` (1 MB, 30 s). A push is scanned by object (`pushedTreeScan.js`), never by
expanding paths. `callTool` runs `assertToolArgs` before any gate: better-sqlite3 binds `['app']` like `'app'`.
Any reference to an image an app supplies (Dockerfile, ONBUILD, `image_ref`, nixpacks file) passes
`imageRefGuard.js`, and `imageTagFor` puts a keyed part in the tag so it cannot be guessed; look an image up with
`builtImageTag` (it also finds tags from before v2.197.0). App variables go to `docker run` through `runEnv.js`,
never as `-e KEY=value`; test shims record them with `test/fixtures/docker-argv-recorder.cjs`. Builds use the
`appcrane-build` network with the classic builder only: BuildKit takes no custom network and nixpacks starts its
own build, so those stay on the default bridge.
`buildImage` also refuses a base or copied image that carries the `appcrane=true` label, whatever its name, and a base
it cannot read. Files of a release are never trusted by a program on the host: an uploaded bundle loses every `.git`
(`dropGitMetadata`), and host git on a release runs only through `repoGit` in contextBuilder.js (explicit git dir,
isolated environment, no transport). Never copy or walk an app's `/data` on the host while its container runs: use a
helper container that mounts only those directories (`copyAppData.js`, `volumeHelper.js`).

## Containers that exit 0 stay down (services/containerRecovery.js, managedDbRecovery.js)
App and database containers run with `--restart=on-failure:2`. Docker does not restart one that exited 0, its own
start included, and Postgres, MariaDB, MongoDB, Redis and any app that handles SIGTERM exit 0 on a host shutdown
(measured on Docker 29.9, 2026-12-25; 137 and 143 do come back). The recovery sweep brings them back: databases first,
through `ensureServer` / `provision` (Redis needs its ACL user again), then each app by `envWake.startStopped`
(`docker start` with a wake's checks), then the full re-run of the live release as the fallback. `isLiveContainer`
decides whether the stopped container is the live release's: created before the first deployment row after the live one.
`test/container-recovery-live.test.js` runs it against real Docker.

## Previews are hidden child apps (services/previews/, migration 356)
A preview of a pull request or branch is an `apps` row (source_type 'upload', slug `<app>-pr-<n>` / `<app>-br-<word>`) plus an
`app_previews` row naming its parent. `previews/index.js` checks the branch out itself, drops `.git` and calls `deployApp` with
`preExtractedDir`; nothing else puts code in one, and `deployApp` refuses production for it. A new list or count of apps that
people see must leave previews out: `notPreview('<alias>')` from `previews/store.js` in the SQL (the licence count does).
Infrastructure that acts on containers (Caddy, health, metrics, sleep, disk) must keep including them.
Roles: three triggers on `app_user_roles` mirror the parent's rows to its previews, so any path that changes a role reaches them;
never change a preview's roles directly (`applyAppRole` refuses). Copy a new per-app restriction (egress, runtime, access rules)
in `copyGuards`, or a preview is less confined than its app. `parent_id` has no ON DELETE on purpose: `deleteApp` removes the
previews first. Forks are never run (`syncPullRequests` compares head.repo to the app's repository); sandbox variables are
copied only when `share_sandbox_env` is on, and never secret-store references. Status 'closing' is set before a removal and
finished by the build loop or the sweep, so a removal never races a build.

## Comments on the page (services/appComments/, migration 358)
`app_comments.app_id` is always the app, never a preview (`commentPlace`): preview rows go on merge, the discussion stays. Asked
through a preview's slug, only that preview's comments exist. The page is stored as a path inside the app without its query
string, which can carry a token. Pins are drawn by the dashboard over the frame (`components/comments/`); it never puts anything in
the app's page. For an app on its own host the positions come from `server/assets/app-picker.js` (`appcrane-locate`), which must
keep answering positions and the path only, never page text, and only to the platform origin.

## App analytics (services/appAnalytics/, routes/appAnalyticsIngest.js, migration 359)
An app that loads `/__appcrane/analytics.js` posts page views and Core Web Vitals to `/__appcrane/analytics` on its own
host. A report is not a visit: it never calls `noteRequest`, never reaches the container, and its Caddy route on a custom
domain without sign-in (two exact paths, the only ones AppCrane answers there) carries `visitSkip`. Keep that, or an open
tab keeps an idle app awake. Only daily counters and histogram buckets are stored, never a row per hit or anything about
the visitor; the browser keeps today's date in localStorage, so public text must not say nothing is stored on the device.
On `/<slug>` mounts all apps share one origin, so another app's script can forge numbers: never use them for a decision
(sleep, billing, access). Read by the app's owner and platform admins only. New tables are never `WITHOUT ROWID`: key
rotation and the restore drill read `rowid`.

## Audit chain amendments (services/auditChain.js recordAmendment, migration 360)
Nothing may change a sealed `audit_log` row without recording it: the verifier reports the row as
`modified` for good. AppCrane's own change (today only `auditLegacyScrub.js`, which masks old secrets)
calls `recordAmendment` in the same transaction, for rows that matched their seal just before: a signed
checkpoint of kind `amendment` naming each row, its sealed hash and its hash now. `verifyChain` accepts
exactly that content and counts it in `amended`. Never use it to clear a report whose cause is unknown.

## Host-side builds never follow an app's links (utils/paths.js assertNoOutsideLinks)
Any tool that runs on the host over a release directory (nixpacks) gets `assertNoOutsideLinks(releaseDir)`
first; single files are read through `regularFileInside`.

## Sign-in providers and helper containers (2.202.0)
- An IdP set through an IT setup link is held for platform admins (`services/ssoAdminHold.js`, settings
  `oidc_admin_hold` / `saml_admin_hold` = the change id). Every new way to map an SSO identity to an account goes
  through `findOrLinkSsoUser`, which checks it for bound accounts too; a direct `sso_sub` / `saml_name_id` lookup that signs
  someone in or issues a token calls `heldForAdmins` itself (`oauthIdJag.js`).
- `services/idTokenVerify.js` is the only id_token check; its algorithm list is fixed. A token naming a `kid` the
  IdP does not publish is refused; only a key set with no kids at all falls back to trying each key.
- A root helper container never runs the app's own image (`HELPER_IMAGE` only for app data) and has all capabilities
  dropped but `HELPER_CAPS`. Data a running app can write is never walked or unpacked from the host
  (`extractIntoLiveData`, `copyAppData`, `removeInsideAppData`).
- `test/bypass-paths-caddy.test.js` sends odd path spellings through a real Caddy; it needs `CADDY_BIN`, `caddy` on
  PATH or the `caddy:2` image, else it skips.

## Limits on what one person can make the server hold (services/stagingQuota.js, utils/safeExtract.js)
Every new `INSERT INTO staged_files` (or other way to park uploaded bytes) calls `assertStagingRoom` first,
or `reserveStagingRoom` while a body is still arriving. Archives go through `safeExtract` only: it bounds the
unpacked bytes and entries, runs adm-zip in a worker, and pipes tar.gz through a byte counter. Never read a
response with `arrayBuffer()` when its size is not ours: fetch inflates, so count the chunks (`remoteFetch.js`).
A domain someone names for an app goes through `domainAliases.claimDomain`, on create too, never
`validateCustomDomain` alone.

## AppCrane's own Teams alerts (services/platformChat.js)
`sendPlatformAlert(event, { key, title, lines, url, button })` posts to the channels a platform admin added. Everyone in the
channel reads it, so never pass a deploy error, a log line, a request's text or an intake answer: those are the owner's. It never
throws or waits; do not `await` a delivery in a deploy path. A `key` drops the same alert for 10 minutes; leave it out where a
later state would be hidden (down, back up, down). A new event goes in `PLATFORM_CHAT_EVENTS`; `chatNotify.js` is for hosted apps' own messages.

## Own branding (services/branding.js, licensed)
`activeBranding()` is null without a valid licence, and every reader must treat null as AppCrane's own look. `GET /api/branding`
is open to anyone (sign-in page), so nothing private goes in it. The logo is PNG or JPEG checked by its bytes; never allow SVG
(served from the dashboard's origin). Text sits on the accent and the accent on the page: take colours from `accentFor()`, never
the saved colour. `utils/errors.js` gets it through `setErrorPageBrand`, not an import (branding.js imports errors.js).

## Guests and access end dates (services/guests.js, guestSignin.js, accessEnds.js; migration 362)
A guest is a `users` row with `kind = 'guest'`, so every `kind = 'human'` filter leaves guests out. Their session has
`identity_sessions.scope = 'guest'`, and every authenticator asks for scope 'platform': guests are refused everywhere by
default. Only `/api/identity/verify`, the app handoff, sign-out and `/guest` accept 'guest'. Never add 'guest' to another
scope check; `test/guest-access-routes.test.js` tries a guest session on every route of the real server. Triggers keep a
guest from an app role above user, a platform role, a password, an API key or an IdP identity: new credential columns or
tables need one too. An end date lives in `app_access_ends` and is enforced by `resolveAppRole` at that second; the
one-minute 'access-ends' job then removes the role. So any new check of "may this person open the app" goes through
`resolveAppRole`, never through `app_user_roles` alone. Owners have no end date, and a role that came from a SCIM group
cannot get one (the next sync would bring it back). `guest_access_policy` is off | platform_admins | app_owners.

## Trial installs without a domain (scripts/lib/trial-address.sh, server/utils/sharedDomain.js)
A trial server's `CRANE_DOMAIN` is `<ip-with-dashes>.sslip.io`. Everyone else's servers sit under sslip.io too and it is not
on the Public Suffix List, so anything that trusts "the same registrable domain" or a same-site request must ask
`onSharedDomain()` first (the embedding default and `cookieWriteAllowed` do). `CRANE_TLS=internal` (private address) makes
`generateCaddyfile` emit `tls internal`. `.github/workflows/install.yml` runs the real installer on a clean runner and then
`scripts/ci/install-trial.sh`: sign-in link, demo app, `crane domain`. The demo app is `templates/demo` plus the static-site
template's `identity.js` (`DEMO_SHARED` in scaffoldTemplates.js); it is not in `SCAFFOLD_TEMPLATE_IDS`, so no MCP schema lists it.

## Importing a foreign database (server/services/dataImport/)
A dump from Lovable, Anything or anyone's Postgres is hostile SQL. psql never parses it: `sqlReader.js` splits it, `classify.js`
keeps or drops each statement, and `build.js` hands every kept one to the SERVER inside a random dollar quote (`DO ... EXECUTE`) and
rebuilds each COPY line, so `\!`, `\connect` and `COPY FROM PROGRAM` in a dump do nothing. The load runs as the app's own login into
the staging database and the superuser only prepares, counts from pg_catalog and swaps; never evaluate an imported view, function or
default in a superuser session. `pg_restore` on an uploaded archive runs only in the throwaway container of `archiveReaderArgs`.
What is required (tables, rows) aborts the whole load; the rest lands in `skipped`. Rows are loaded before keys, indexes and
triggers. E-mails of imported people live only in `data_imports.result_json` (7 days), never in an audit row, a log or an MCP answer.
`auth.users` keeps the columns in `USER_COLUMNS`; password hashes only with `keep_passwords`. `test/data-import.test.js` runs it on a
real Postgres 16 when the machine has one (GitHub's runners do).

## Approve from Teams (server/services/teamsBot/, services/accessDecision.js)
`POST /api/teams-bot/messages` has no session: Microsoft's signed token is the only credential (`verify.js`: RS256, issuer,
audience, validity, `serviceUrl` claim, key endorsed for msteams). Never add a way to skip a check. The bot token goes only to the
hosts in `connector.js`. A button is a claim: `inbound.js` reads who pressed it from the Teams roster, needs the configured tenant, no
guest, and exactly one active human user whose e-mail is the UPN or address, then calls the service the dashboard calls. Approving a
release in Teams needs `teams_bot.direct_release` (a press is not a recent sign-in); without it the card links to `/decide`.
Access requests are decided only through `decideAccess` (MCP, `/decide`, Teams), which never lowers a role. Cards are built from the
row (`cards.js`), hold names and versions only, and `refreshCards` (60 s) edits the ones decided elsewhere. Bot channels are rows of
`platform_chat_channels` with kind `teams-bot`, `url_enc` NULL and no events until an admin picks them. Live Teams was never reached
from a test: `test/teams-bot.test.js` stubs Microsoft with its own signing key.

## Sandbox as another person (services/sandboxViewAs.js)
`/api/identity/verify` swaps the identity for a sandbox request only, after the real person passed the access check;
visits and the audit log keep the real person. `X-AppCrane-Auth-Via: view-as:<real id>` says so and is covered by the
v2/v3 signatures, so no v1 signature is issued then: with one, an app could drop the header and pass the other person's
identity on to the LLM or connections gateway. Anything on AppCrane's side that reads a passed-on identity must go
through `verifyPassedIdentity` or `realActorId`.

## The Launch page and copies of an app (services/launchPage.js, copyApp.js, routes/installApp.js)
Tags (`app_tags`, up to 8, any word) are not `category` (one, on the apps row; the dashboard called it Tag until
v2.211.0). Screenshots live in `apps/<slug>/screenshots/<id>.<ext>`, typed by their bytes, and need access to the app
to read; the icon and `app-icon.svg` are public. `copyApp` takes one tree (the production release's `.git`, else
sandbox's, else a Crane-hosted repository's tip) as one parentless commit with every `.env*` removed: never clone
history or copy values of variables, only their names. It creates through `callTool`, so the app limit, slug rules
and intake apply, and it refuses an existing slug itself, because `appcrane_create_managed_app` would "repair" it.
This module's git runs with literal pathspecs. The manifest is fetched by the browser with the cookie only, so
`installApp.js` resolves the session itself and answers 404 to anyone who may not open the app.

## Moving an app between servers (services/moveApp/, routes/appMoves.js, 2.215.0)
The file comes from a server nobody here controls. `parseSettings` rebuilds the settings from known fields: a new field
is added in `export.js readSettings` and there, checked as if a person had typed it. Never carry a setting that opens the app
wider (visibility, sign-in exceptions, domains, ports, tokens); put it in `left_behind` and in the to-do list. Login names repeat
between servers (`crane_a42_u` is another app here), so a foreign dump is restored with `restoreDatabase({ from })`: no Postgres
privileges, MariaDB definers rewritten, Mongo database renamed. A member name in the tar must match `MEMBER_RE` and be a plain file.
Both halves take a dashboard session only, never an API or MCP key: the file holds every secret. The transfer code is in the
start response and nowhere else. A failed import deletes only the app it created (`before` in `bring`), never one at that address.

## What each app costs (services/appCosts.js, 2.214.0)
`app_cost_days` holds one row per app, env and UTC day, because `metrics_history` keeps 7 days and gateway usage 90. The
sampler, the disk sweep and `recordUsage` write it; coder sessions and request jobs are read from their own tables. AI is an
estimate at list prices, never called a bill. Database servers are shared and named as left out: do not put their use in an
app's row without a way to split it.

## Maintenance mode, messages to users, uptime (2.213.0)
`services/maintenance.js`: `/api/identity/verify` answers for routes with sign-in, Caddy (`maintenanceFor` in caddy.js, to
`/api/_maintenance`) for `caddyCountedRoutes`. A new route kind that skips forward_auth needs both `visitTag()` and
`maintenanceFor()`. Those blocks carry the wake token always, and never a visit tag. Down mails are held while it is on and
sent when it ends if the app is still down. `services/uptime.js` adds one interval per health check to
`app_uptime_days`; a new early return in `healthChecker.runCheck` must say what it was with `noteCheck`.

## Background workers, crane dev and the helper files (2.212.0)
`services/appWorkers.js`: a worker is a `docker exec` child of the server in the app's own container, so it has every
gate, limit and log scrub the app has; never give it a container of its own. Killing the docker client does not end
the process in the container, so every start and stop first runs `STOP`, which ends every process carrying
`APPCRANE_WORKER=<name>` in its environment (POSIX sh, busybox tools only). Rows change only when a deploy passed its
health check. `sleepBlockers` keeps production with an unpaused worker awake.
`packages/sdk/appcrane.js`, `packages/sdk-python/appcrane.py` and `packages/dev/crane-dev.mjs` are single files without
dependencies, served at `/api/sdk/*` and committed by apps into their repositories: keep them that way, keep both
languages and crane dev equal to the signer in `packages/tenant` (`test/builder-tools.test.js` checks all three), and
bump `VERSION` in a file that changes. crane dev listens on 127.0.0.1 only and checks Host and Origin.

## Agent access without a connector (services/agentAccess.js, agentKey.js, routes/agentAccess.js)
A pasted line (`acs_`, born approved) and an agent's own ask (`acr_`, approved at `/mcp/agent?code=`) both end in `redeem()`: a
`user_mcp_keys` row with `agent_access = 1` and `app_id`, 8 hours, made at the swap (only SHA-256 of the code is stored, migration
377). `requireAuth` opens `POST /api/mcp` and exactly `/git/<that app>.git/*` for it and nothing else; `agentCallArgs()` in `callTool`
allows only `AGENT_TOOLS`, refuses production (stage, env, or a production `deployment_id`), `acknowledge_data_loss`, and push tools when
the app auto-deploys production. A new tool is closed to agents until it is added to `AGENT_TOOLS`; add one only if it is safe for a
key that an agent can send anywhere. Any query that lists or acts on people's own MCP keys needs `agent_access = 0`. `POST
/api/agent-access/requests` and `/redeem` are open by design: never let them say whether an app or person exists. The approval page must
keep the code, the address it came from and the warning about links from others (device-code phishing). `agentAccessOn()`: setting
`agent_access`, else off when MCP is OAuth only.
