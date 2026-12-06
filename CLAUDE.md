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
Since v2.151.4 it reads `appcrane.service` first: it refuses to update any checkout
other than the one the unit runs (a retired copy with `crane` still on PATH was
reset instead of the live one on 2026-12-01), and it uses the running server's own
Node binary rather than the first `node` on the shell's PATH.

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

## Releasing: update the website changelog
Every minor or major release (vX.Y.0) also updates the appcrane.dev changelog page
(`/changelog.html` in the separate `appcrane-website` repo) from `release-notes.json`:
run `npm run sync:changelog` there, build with `npm test`, and publish the site with
the release. Patch releases fold into their minor's entry. The page fell 95 minor
releases behind (v2.21 shown at v2.116) before this step was written down.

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

## Releasing: pick the version number from main
Run `git fetch origin && npm run version:next` (add `--minor` for a feature release,
`-- --write` to set package.json and package-lock.json once release-notes.json has the
key). Parallel branches kept claiming the same next patch; `version-guard.yml` now fails a
PR whose number is not above the current main, and fails main if a merge reuses one. Tests
need Node 24 (`.nvmrc`); `npm test` stops with one line on any other version.
`.github/workflows/test.yml` runs the full suite on every push to main and every
pull request (ubuntu-latest, Docker), split across 8 jobs: `TEST_SHARD=3/8 npm run
test:shard` runs one of them locally (`--test-shard` must come before the file list;
after it, node ignores it and runs everything). A test that starts containers pins
`container_runtime_default=runc` after `initDb()`: the test docker shims answer
`docker info` with no runtime list, and with the Pro overlay installed the built-in gVisor
default refuses then (without it the default is runc).

## Releasing: FIPS artifacts have their own tags
The FIPS pieces are built by their own workflows on their own tags, not on `v*`:
`fips-provider-3.5.9` (OpenSSL FIPS provider, `.github/workflows/fips-provider.yml`),
`fips-go-v2` (Caddy and Trivy with the Go Cryptographic Module, `fips-go.yml`) and
`fips-images-v*` (Postgres, MariaDB, Redis and coder images, `fips-images.yml`).
`scripts/fips-enable.sh`, `scripts/fips-caddy.sh` and `server/services/fipsImages.js`
download from those tags, so a FIPS install fails until they are pushed. After a
tag's first run, pin what it printed: the x64 provider hash in
`scripts/fips/provider.sha256`, the Caddy hashes in `scripts/fips-caddy.sh`, the
image digests in `FIPS_IMAGE_TAGS`. See docs/FIPS.md, docs/FIPS-GO.md and
docs/FIPS-IMAGES.md.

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
every `deployApp(` / `promoteApp(` caller is listed there with its gate or its exemption
(AppCrane Pro overlay callers, such as the AppStudio worker, are checked when installed).

## The attestation report never claims a control is met
`server/services/attestation/` measures this install and signs the result as evidence for the
customer's audit. Its wording is "this install's configuration as measured at <time>"; the words in
`wording.js` FORBIDDEN_WORDS (compliant, compliance, certified, certifies, attested by, attests,
guarantee) must not appear in the JSON or the printable HTML, and `test/attestation-report.test.js`
pins that list. A CMVP number is shown only when the loaded provider's BUILDINFO records it. Every
item id needs control references in `controlRefs.js` (identifiers only, never control text). The
gVisor and egress features are read only through `attestation/isolationSource.js`, which reaches them
with `getSync('gvisor' | 'egress')` (`platformDefault` / `platformDefaultSource` are in the gvisor
PRO_INTERFACE for it); without the overlay the isolation items, and the audit items for SIEM sinks and
app streams, say "Requires AppCrane Pro" and report no protection.

## AppCrane Pro registry (server/pro/)
Every Pro feature (`PRO_FEATURES`: `audit_streams`, `gvisor`, `egress`, `coder`) is asked
about through `server/pro/index.js`: `has(feature)` (throws on an unknown name),
`requirePro(feature)` (402 `PRO_REQUIRED`, built by `server/pro/required.js`), and, since every
Pro feature has moved out of this repo (`OVERLAY_FEATURES`: `audit_streams`, `gvisor`, `egress`,
`coder`), `get(feature)` / `getSync(feature)` / `proRouter(feature, name)`. `proStatus().enforced` is false: the licence
is reported only, so an overlay feature runs whenever its files are installed; `_setProForTests`
forces state in tests (`modules: { audit_streams: null }` = not installed). The licence
(settings key `pro_licence`, written only by `PUT /api/pro/licence`) is
`appcrane-pro-1.<base64url payload>.<base64url Ed25519 signature>`, payload
`{licensee, install_id, features, issued_at, expires_at}`, checked by
`server/pro/licence.js` against `LICENCE_PUBLIC_KEYS` (base64 raw 32-byte keys) and
`installId()`, with a 14-day grace. The signing key lives only with the owner (the
private appcrane-pro repo's `bin/keygen.mjs` writes it outside any repo); never put a
private key in this repo, a test fixture or a server. Tests generate throwaway pairs.

Overlay contract (steps 3 and 4 reuse it):
- Pro files keep their exact paths in this tree, so their relative imports of public modules
  are unchanged. Here they are deleted and listed one per line in the `.gitignore` block
  "# AppCrane Pro overlay"; in the private repo they live under `overlay/<same path>` and
  `overlay.json` lists them per feature. `server/pro/installed.json` (gitignored) records
  `{version, features, installed_at}`; the registry reads it at import (top-level await) and
  on `loadPro()`.
- One entry module per feature, `server/pro/features/<feature>.js` (overlay), exporting every
  name in the public stub's `PRO_INTERFACE` (`server/pro/stubs/<feature>.js`). The registry
  refuses an entry that lacks one and uses the stub. The stub is the fail-closed behaviour of
  DESIGN.md's "rule for a missing package"; for audit streams: routes 402 behind their usual
  auth, Job Health `siem:<id>` / `app-audit-streams` failing with the notice, rows and cursors
  untouched, IT setup 'siem' changes 402, app audit settings report streams off and
  `owner_streams_available: false`. For gVisor: built-in default runc; an app whose runtime
  resolves to runsc through the platform setting, its override or its plan floor
  (`services/plans/runtimeFloor.js`, public) is refused (402) at every start, never run on runc.
  For egress: an app with enforcement on (`egress_mode` or `app_egress`) is refused before its
  running container is stopped; `egress_coder_mode` enforce refuses every helper container.
  Their routes 402 behind their usual guards (step-up kept on the egress writes).
  Governance (`services/governance/risk.js`) reads both through `getSync` (`effectiveRuntime`,
  `egressMode`, in both PRO_INTERFACEs): without Pro their control rows carry `pro_required`
  (the page says "Requires AppCrane Pro"), `platform.egress_mode` is null and the `no_gvisor` /
  `egress_open` signals are not counted.
  For the coder (sessions and their containers, Ask, AppStudio agent runs, the Crew app coder,
  per-user Claude tokens, per-app Claude credentials, the platform Anthropic key's route):
  `/api/coder`, `/api/ask`, `/api/appstudio`, `/api/me/claude-token` and
  `/api/apps/:slug/claude-credentials` 402 behind their sign-in (the last two are mounted in
  `routes/me.js` / `routes/apps.js` behind `requireMe` / `requireAppAccess`); `routes/mcp.js`
  refuses a coder session MCP key (402) and the boot (`recoverOrphans`) revokes every open one
  and removes the containers labelled `appcrane.container.type` app, ask, job, context, plan,
  crew-coder or workspace-helper (no other); `crew.js` refuses a task to an app coder; the
  seams in `deployer.js`, `appDelete.js`, `appRename.js` and auto-patch (`coderState`) do
  nothing. Sessions, tokens, credentials, the platform key's ciphertext and workspaces are kept.
  Kept public: `coderMcpKey.js`, `builder/helperSandbox.js`, `coderRequestView.js` +
  `builder/requestsPrompt.js`, `crewAppCoderAgents.js` (identities, reserved names),
  `platformAnthropicKey.js` (storage; its only public importer is `platformAnthropicKeyBoot.js`,
  which still moves `ANTHROPIC_API_KEY` out of `.env` and the environment without Pro).
  The coder's entry module imports every coder module on first use, never at load: the coder
  reaches back to the registry (`helperSandbox.js` -> `containerIsolation.js`), which loads
  entry modules under top-level await, so a static import there hangs the boot.
- Every container start reaches egress and gVisor through one public decision point,
  `server/services/containerIsolation.js` (`assertStartAllowed` before a stop or a `docker
  start`/`restart`, `appStartIsolation` + `placeAppContainer` in `docker.js` runAppContainer,
  `helperIsolation` via `builder/helperSandbox.js`, `helperRuntimeArgs`; the coder's own start
  paths are in the overlay and held there by `test/pro-coder-overlay.test.js`). A new file that runs
  `docker run/create/start/restart` fails `test/container-start-gate.test.js` until it is listed
  there as gated or exempt (AppCrane's own containers); the same test holds each pre-stop gate
  ahead of its stop. `test/pro-isolation-stubs.test.js` drives the refusals.
- Public code never imports an overlay path statically (a missing file stops the boot);
  `test/pro-overlay-imports.test.js` fails on one, and on a literal `import()` of one outside
  tests. The SPA places Pro components through `studio-web/src/components/pro/proSlot.tsx`
  (`import.meta.glob`, "Requires AppCrane Pro" when absent); add a new one to its glob list and
  to `proComponents.tsx`.
- Migrations, tables, key rotation and `settingsOwnedKeys.js` stay public.
- Tests that need Pro files live in the overlay (`overlay/test/`). A public test that touches
  a Pro feature branches on `proInstalled(feature)` from `test/pro-overlay.js` and must pass
  in both states.

Developing with Pro (needs the private appcrane-pro checkout next to this one):
`node ../appcrane-pro/bin/install-overlay.mjs .` copies the overlay in (it refuses a path
missing from the `.gitignore` block, so a Pro file can never be staged here), then restart and
rebuild studio-web. Edit Pro files in place, copy them back to `appcrane-pro/overlay/`, and
`node ../appcrane-pro/bin/uninstall-overlay.mjs .` before committing here. Run the affected
tests in both states. Without the private repo everything here runs on the stubs.

## Migrations and route checks
- test/restart-incidents-docker.test.js OOM case: on a failure, read the `recorded:`/`docker:` part of the message. `crash` rows with `oom=false` mean Docker never reported the OOM (seen with containerd on cgroup v2); fewer rows than `restarts=`+1 mean deaths the watcher never saw. The watcher waits up to `OOM_GRACE_MS` (3 s) for a late `oom` after an exit 137.
- A migration file must match `^\d{3}-[a-z0-9-]+\.sql$` (`MIGRATION_NAME_RE` in server/db.js). Anything else in server/migrations is skipped with a warning at boot; `test/migration-filenames.test.js` fails if a shipped file does not match.
- `scripts/check-route-authz.mjs --strict` (CI and the pre-commit hook): every route whose full path, mount prefix included, has `:slug`/`:appSlug`/`:app`/`:appId` needs `requireAppAccess`/`requireAppUser`/`requirePlatformAdmin` before its handler. An `:id` route whose handler SQL touches a table with `app_id`/`app_slug` needs a route-level guard or an `ID_ALLOWLIST` entry naming where the row's app is checked. Exceptions live in `ALLOWLIST`/`ID_ALLOWLIST` with a reason; stale entries fail. Since v2.158.7 it also fails on a router no mount can be traced to (mount it from server/index.js or a route file, or export it as a router variable or a local factory call) and on a route path or mount prefix it cannot read (write a literal, a file-level string constant, or an `export const` imported from a relative module); app params also include `:repo` and any `*Slug` / `*_slug` / `app_*` name. A `proRouter('feature', 'name')` mount (from server/index.js or a route file) is followed into the Pro entry module `server/pro/features/<feature>.js`, read from disk and never imported, to the route file whose router it exports (a re-exported import, or a `lazyRouter(() => import(..))` / loader-table wrapper, read as that file's default export), carrying prefix and mount guards. Without the entry module the mount checks nothing and is no error; with it, an export the check cannot trace is reported as unreadable. Run it with the overlay installed too.
- Live egress tests give the Docker Desktop relay a per-process name (`_setRelayNameForTests` in services/egress/container.js); never `docker rm -f crane-egress-relay` from a test.
