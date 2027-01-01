# AppCrane operations playbook (MCP-only)

You are an agent operating an AppCrane install through MCP. Every action you
take in this guide is an `appcrane_*` tool call. There is no `curl`, no `gh`,
no shell — if a tool doesn't exist for a thing, the thing isn't an
agent-runnable thing on this platform.

If you're onboarding a brand-new app, call
`appcrane_get_guide(topic="onboarding")` instead — that playbook covers paths
(a)/(b)/(c)/(d). This guide is for everything that comes after.

## How AppCrane is organized

- **Apps** are containerized workloads behind one of two URLs:
  `{{HOST}}/<slug>` (production) and `{{HOST}}/<slug>-sandbox` — or, with
  per-app origins on, `<slug>.<isolation domain>` and
  `<slug>-sandbox.<isolation domain>` (see "Per-app origins" below).
- Most apps have a **GitHub source of truth** — either a user repo
  (`source_type='github'`) or an AppCrane-managed repo on a service account
  (`source_type='managed'`). An app can also be **upload-only**
  (`source_type='upload'`, v2.53.0): no repo, releases arrive as bundles. That
  is a deliberate mode, not a broken one — do not "fix" it by attaching a repo.
- `source_type='managed_legacy'` is different and DOES need migration: it marks
  pre-v2.3.1 upload apps, which redeploy an old release directory and cannot
  accept new bundles.
- **Deploys** are git-clone → build container → swap. They run sandbox-only
  by default; promotion to production is a separate step.
- **Identity** has two tiers globally (`platform_admin`, `admin`, `user`) and
  three per-app (`owner`, `admin`, `user`). Platform admins are implicit
  owners of every app.

## The deployment lifecycle

Every `appcrane_deploy` returns a `deployment_id`. The deployment moves
through these statuses:

```
pending → building → deploying → live
                                 ↘ failed
                                 ↘ rolled_back
```

- **pending** — queued; container hasn't started building.
- **building** — `docker build` is running. May take 1-10 minutes.
- **deploying** — image is built; AppCrane is swapping containers and
  running the health probe.
- **live** — health check passed; new container is serving traffic.
- **failed** — anything pre-build (clone failed, npm install died, supply-chain
  SHA mismatch, manifest invalid) OR health probe never returned 200.
- **rolled_back** — deploy completed but a later operation reverted it.

After triggering, **don't poll `appcrane_get_logs`** in a loop. Use
`appcrane_wait_deploy(deployment_id, timeout_sec=180)` — it blocks server-side
until the deployment hits a terminal status (max 600s), then returns.

## Diagnosing failures — pick the right tool

The biggest agent mistake is reading runtime container logs when the
container never started. Two log surfaces, two tools:

| Symptom | Use | Why |
|---|---|---|
| Deploy failed in 1-2 seconds | `appcrane_get_deploy_log(deployment_id)` | Pre-build error — clone, npm install, docker build, health-validate. Runtime logs don't exist. |
| Deploy went live but app behaves wrong | `appcrane_get_logs(slug, env, lines, search)` | Runtime stdout/stderr from the running container. |
| Health endpoint returns 5xx | `appcrane_get_health(slug, env)` | Server-side fetch of the app's `/api/health` from the internal port — bypasses Caddy auth, gives you the real status code + body. |
| Need to inspect a file inside the running container | `appcrane_ls(slug, env, path)` + `appcrane_cat(slug, env, path)` | Validates what actually shipped (e.g. `/app/dist/assets/`). Paths must start with `/app` or `/data`. |
| Need to push a file >256KB into a container | `appcrane_push_staged_file(slug, env, token, dest)` after staging it with `appcrane_stage_upload_url` (or `POST /api/files/staged`) | Large files can't go through JSON-RPC tool args. |
| Need to deploy but the repo path is unavailable | `appcrane_deploy_artifact(slug, env, token)` after staging the bundle with `appcrane_stage_upload_url` (or `POST /api/files/staged`) | Deploys from bytes, touching GitHub not at all. This is the fallback when the service-account PAT returns 401 and every managed-repo write fails — and the only deploy path a `dhk_mcp_*` key can take, since dhk_app_* keys were removed in v2.2.12. |

### Renaming an app

`appcrane_rename_app(slug, new_slug, redirect?)` (platform admin), or
`POST /api/apps/<slug>/rename` for the same thing over REST. Both run the same
code. `appcrane_update_app` cannot do it — that tool changes name, domain and
source, never the slug.

Who: the app's owner or a platform admin (app admins and members are refused).
An owner always keeps the redirect and may rename an app at most 3 times in 24
hours; `redirect: false` is platform-admin only. The new slug may not be another
app's slug, nor an old slug another app still redirects from, nor a path
AppCrane reserves, nor offensive. Words that read like an AppCrane page or a
trust signal (admin, login, support, official, ...) are refused for everyone
but platform admins.

The rename is **not destructive**. Deploy history, env vars, ports, per-app
roles and grants all key off `apps.id`, not the slug, so they survive untouched.
The old slug is recorded in `slug_aliases` and keeps redirecting, the data
directory is moved, Caddy is reloaded, and every live environment is redeployed.

Two things it does **not** do: a managed app's `AMC_<slug>` GitHub repo keeps
its original name (the stored `github_url` keeps clones working, but the names
diverge permanently), and any external DNS pointing at the old URL is yours to
re-point. It does not touch `domain` either — a custom domain already on the app
carries over untouched.

**Need a slug another app is holding?** Do not delete that app — rename it out
of the way with `redirect: false`, then take the slug:

```
appcrane_rename_app slug="wanted"  new_slug="wanted-retired" redirect=false
appcrane_rename_app slug="realapp" new_slug="wanted"
```

`redirect: false` matters: without it the retired app keeps an alias claiming
the slug you are freeing. This frees the data directory too, which deleting does
not — `DELETE /api/apps/<slug>` clears the rows and stops the containers but
leaves `data/apps/<slug>` on disk, and a rename onto a slug whose directory
still exists is refused (a directory rename only succeeds onto an empty target).
Renaming the squatter is non-destructive and reversible; deleting is neither.

### Large files in a managed app

Never type a large file out in a tool call. Use the first of these that fits:

1. **You are changing part of a file in the repo**: `appcrane_managed_patch`
   with a unified diff (`diff -u old new`). Only the changed lines are sent.
2. **You have a shell**: `appcrane_stage_upload_url { slug, filename, size, sha256 }`,
   run the curl it returns, then `appcrane_push_to_managed_app` with
   `files: [{ path, staged_token }]`. No API key is in the command.
3. **The file is at a URL**: `appcrane_stage_from_url`, then the same push with
   its token.
4. **None of these can work**: `appcrane_managed_push_chunk` +
   `appcrane_managed_assemble`. You emit every character, so a 240 KB page takes
   about 20 minutes. Above about 128 KB or 8 parts it is refused unless you send
   `no_faster_way: true`.

### Deploying without a repo, entirely over MCP

For an app with no GitHub repo — or when the repo path is broken — bytes reach
AppCrane over MCP with no curl:

**Pick by where the bytes are, not by habit.** All of them end in a staged token
for `appcrane_deploy_artifact`; they differ enormously in cost.

1. **The file is reachable at a URL** (release asset, S3/R2 presigned link) —
   `appcrane_stage_from_url { url, sha256 }`. AppCrane downloads it. Costs the
   same few dozen tokens whatever the size. Prefer this.
2. **You have a shell** — `appcrane_stage_upload_url { slug, filename, size, sha256 }`
   returns a URL, a token and a ready curl:
   `curl --fail-with-body -sS -X PUT -H "Authorization: Bearer <token>" -H "Content-Type: application/octet-stream" --data-binary @<file> https://<host>/api/stage/upload`.
   Run it once. No API key appears in the command and the bytes never enter
   your context. The token works for one PUT within 10 minutes and only for
   bytes of exactly that size and SHA-256; a refused PUT (400 SIZE_MISMATCH or
   SHA256_MISMATCH) uses it up, so call the tool again. Never put the token in
   the URL: a request with a query string is refused. The reply's
   `staged_token` (already named by the tool) goes to the next step below.
   The older channel still works:
   `curl -F file=@dist.zip -H "X-API-Key: <your dhk_mcp_ key>" https://<host>/api/files/staged`
   (that endpoint accepts MCP keys).
3. **Neither, and the file is small** — `appcrane_stage_chunk` +
   `appcrane_stage_assemble`. Capped at 8 parts on purpose: every byte here is
   emitted by the model, one base64 character at a time, so a large file costs
   output tokens per character and fails the digest on a single typo.

```
appcrane_stage_from_url  url="https://.../dist.zip" sha256=<digest>
appcrane_deploy_artifact slug="myapp" env="production" token=<from staging>
```

Pass the whole-file `sha256` wherever you stage — it is what ties the deployed
artifact to the one you built, and it becomes the release identity
(`commit_hash = sha256:<digest>`). An upload app can also be redeployed from the
release it is already running, with no new bundle, via `appcrane_deploy`.

`stage_from_url` is https-only, does not follow redirects, and refuses hosts
that resolve to private or link-local addresses — a server that fetches URLs on
request is one prompt away from being a proxy into its own network.

### A self-update that fails on EBADENGINE

```
npm error code EBADENGINE
npm error notsup Required: {"node":">=22"}  Actual: {"node":"v20.20.2"}
```

Seen on AppCrane **older than v2.57.0**, where `.npmrc` set `engine-strict=true`
and npm refused to install Node-22 dependencies onto Node 20.

It happens on hosts provisioned below the current floor, because the updater
that runs is always the version being upgraded **from** — a box on a release
older than v2.51.0 has an updater with no Node step. Its `git reset --hard`
succeeds and the `npm install` after it does not, so the tree ends up ahead of
`node_modules` and the update stops.

From v2.55.2 the updater reconciles the runtime *before* it moves the tree, and
reads the floor from the release it is about to install rather than the one it
is replacing — so a refusal on a newer updater is a clean no-op.

From v2.57.0 the stall does not happen at all. `engine-strict` is gone, so the
install completes on the old runtime and the old updater reaches its own
`process.exit(0)`; systemd re-execs, and `scripts/safe-boot.sh` raises Node to
the floor before the app starts. Nothing to do by hand. If the runtime cannot be
raised and the new release genuinely cannot run, the boot crashes and the
sentinel rolls back to the previous SHA.

**The fix is a restart, not a repair.** systemd's `ExecStart` is
`scripts/safe-boot.sh`, a file inside that tree — so the reset that failed to
finish still delivered a new boot wrapper. On the next start it raises Node to
the floor and runs the install the update could not.

From v2.56.0 a platform admin can trigger that without ssh:

```
POST /api/self-update/restart?confirm=1
```

It writes nothing and fetches nothing — it exits so the supervisor re-execs on
the code already on disk. Older hosts need the shell:

```bash
sudo systemctl restart appcrane
```

`Restart=always` means a reboot or a crash does the same thing unattended. If
the host does not permit an automatic upgrade (no apt, or no root and no
passwordless sudo) the wrapper still boots and logs the two commands to run —
check `journalctl -u appcrane | grep safe-boot`.

### Caddy, Node security releases and reboots

An update also patches the host: Caddy is upgraded to the latest in its package
repository after the new binary validated the live Caddyfile (the FIPS build and
`APPCRANE_SKIP_CADDY_UPGRADE=1` are left alone), Node moves to the newest security
release of its line as listed on nodejs.org, and a reboot that apt asked for
(`/run/reboot-required`, a kernel or libc6 update) is done when the admin allowed it:
the dashboard asks during the update, `crane update` reboots unless `--no-reboot`
or `APPCRANE_SKIP_HOST_REBOOT=1`. The reboot waits for running deployments (up to
10 minutes), is scheduled one minute ahead (`sudo shutdown -c` cancels it) and is
refused while docker, caddy or appcrane is not enabled at boot. `crane host-update`
runs only this step. The result is audited as `host-update`.

### A crash loop after a Node upgrade

```
The module '.../better_sqlite3.node' was compiled against a different
Node.js version using NODE_MODULE_VERSION 115. This version requires 127.
```

better-sqlite3 is a V8-ABI addon, not N-API, so **any** Node major change breaks
it — including one `unattended-upgrades` applies with no AppCrane update at all.
The process then dies on every boot.

`scripts/safe-boot.sh` repairs this on the way up (v2.58.0): it probes the addon
before starting the app and runs `npm rebuild better-sqlite3` when it fails. A
restart is enough. Two things worth knowing if you are diagnosing it by hand:

- **`require("better-sqlite3")` succeeds on a mismatched ABI.** The addon loads
  lazily, on the first `new Database()`. Any health check that only requires the
  module will report a host healthy seconds before it crash-loops.
- **`npm install` does not fix it.** npm treats node_modules as satisfied and
  skips the addon. Only `npm rebuild` recompiles against the new ABI.

Pinning Node in apt (`/etc/apt/preferences.d/`) stops unattended-upgrades moving
the major version, at the cost of also holding back Node security updates. It is
a reasonable belt-and-braces measure; the rebuild is the one that reaches hosts
you have not pinned yet.

### Vulnerability scanning

Every deploy scans the release's dependency manifests against OSV, and a daily
pass rescans the fleet — advisories get published after a deploy, so scanning
only at deploy time goes stale on its own. `package-lock.json`, `go.sum`,
`Cargo.lock`, `Gemfile.lock`, `poetry.lock`, `Pipfile.lock` and `uv.lock` are
read, with the ecosystem tracked per package (OSV's answer depends on it).
`requirements.txt` is read for its exact `==` pins only; every other line names
no installed version, so it is never guessed at and the release check warns
about it instead. A project with only a `pyproject.toml` has nothing to scan,
and the scan says so.

Findings are **reported, never blocking**. A scan that fails a deploy turns a
security signal into an outage, and the first time it does someone switches it
off. A manifest that cannot be *parsed*, however, fails the whole scan rather
than contributing nothing to one that then reports `ok` — a scan that looked at
nothing must not look like a clean scan.

Owners get a daily digest for their own apps; platform admins get the fleet.
`appcrane_scan_report` answers the same question on demand and is scoped to what
the caller can see.

**Read `coverage` before the findings.** The report opens with the arithmetic —
`COVERAGE: 30 of 99 app/stage rows have a usable scan result (30%) — 69 do not:
67 skipped, 2 never scanned` — because the one-word verdict cannot carry it.
`assurance` is still `none` / `partial` / `complete` and still means what it
always did, but `partial` is true of 30 of 99 and of 98 of 99 alike: it is not a
synonym for "mostly covered", and relaying it without the counts is how a fleet
that is under a third scanned gets reported as broadly covered. `skip_reasons`
and `error_reasons` name WHY rows are uncovered, counted and most-common first,
from the reason each row recorded — quote them instead of "67 skipped", because
most skips share one cause and it is usually fixable.

Fast deploy failure (<5s) almost always means the build never started.
**Always start with `appcrane_get_deploy_log` for fast failures**, not
`appcrane_get_logs`.

## App config — read, update, never re-create

If you need to change a field on an existing app (github_url, branch, token,
visibility, resource limits, etc.) DO NOT delete and re-create the app. Use:

- `appcrane_get_app(slug)` — returns the full record including a `config`
  block with every mutable field (token shown as a boolean `token_set`,
  never plaintext).
- `appcrane_update_app(slug, ...)` — patch any subset of name / description
  / category / domain / source_type / github_url / branch / github_token /
  visibility / public_access / image_retention / frame_ancestors /
  max_ram_mb / max_cpu_percent. Empty string clears a string field;
  omitted fields are left alone; `github_token` semantics: omit = keep,
  `""` = clear, value = rotate (encrypted at rest).

`image_retention` counts the PREVIOUS per-commit images kept per environment,
on top of the one that is running. It defaults to **1**, so the previous
release's image stays on the host and `appcrane_rollback` to that release
restarts it instead of rebuilding — which is what makes a rollback fast in the
incident it exists for. Rolling back FURTHER than one release, or rolling back
an app whose `image_retention` is 0, rebuilds the target commit first. Raise it
on apps that get rolled back deeper; set it to 0 only to reclaim disk, and
expect every rollback on that app to rebuild.

## App health endpoint contract — required, server-enforced

Every deployable app MUST expose an HTTP endpoint that returns JSON with
both `status` and `version` fields. The deploy validator rejects apps
whose health endpoint doesn't return both. Default path is `/api/health`;
override via `deployhub.json:be.health`.

Minimum acceptable response:

```json
{ "status": "ok", "version": "1.2.3" }
```

If you see "Health endpoint not responding" or "version field missing" in
a deploy log, the fix is on the app's code side — add or fix the route,
push, redeploy.

## Environment variables

```
appcrane_get_secret(slug, env)          — list keys with MASKED values (safe for chat)
appcrane_reveal_secret(slug, env, key)  — plaintext of ONE key (lands in transcript; audited)
appcrane_set_env(slug, env, key, value) — upsert a single key
```

Values are encrypted at rest (AES-256-GCM). `appcrane_get_secret` never returns
plaintext — you get is_set / length / a last-3-char preview / a sha256 fingerprint,
which is what you need to check "is X set?" or "did it change?". Only
`appcrane_reveal_secret` returns a real value, one key at a time, and that value
appears in the conversation — reveal only when the user explicitly needs it, not
to inspect config. Setting an env var does not redeploy automatically — call
`appcrane_deploy` after changes to make them take effect.

`appcrane_set_secret` with an empty value stores an empty value. To remove a variable use
`appcrane_delete_secret(slug, env, key)`; neither keeps a copy of the old value.

### Values kept in AWS Secrets Manager

When this AppCrane has a secrets provider configured (`APPCRANE_SECRETS_PROVIDER`), an
env var can hold a reference instead of a value:

```
appcrane_set_secret(slug, env, key, value, store="secrets_manager")  — value goes to AWS, AppCrane keeps secretsmanager:<KEY>
appcrane_set_secret(slug, env, key, value="secretsmanager:NAME")     — point at a secret that already exists
appcrane_set_secret(slug, env, key, value="secretsmanager:NAME#fld") — one field of a JSON secret
```

REST: `PUT /api/apps/:slug/env/:env` with `{ "vars": {...}, "store": "secrets_manager" }`.

- A reference is a name, not a path. It always resolves to `<prefix>/<namespace>/<env>/<NAME>`
  (default prefix `appcrane/apps`), so an app reaches only its own secrets and sandbox
  cannot read production. ARNs, slashes and `..` are refused when set and when resolved.
- `<namespace>` is a random value on the app's row. It is not the slug or the id, because
  a slug can pass to another app and a restore hands an id out again. A platform admin gets
  it from `GET /api/settings/secrets-provider/app-path/<slug>`; a reference that finds no
  secret fails naming the path it looked at.
- It is resolved at every deploy and restart and injected like any env var. A reference
  that cannot be read fails that deploy or restart, names the key, and leaves the running
  container alone. The reference text is never injected.
- `appcrane_get_secret`, `appcrane_reveal_secret` and the env list show the reference text
  with `source: "secrets_manager"`. They never fetch the value.
- Removing the env var, or deleting the app, does NOT delete the AWS secret. The env var
  delete response names it as `aws_secret_retained`; an app delete logs the app's path as a
  warning. No later app can read what is left. Delete it in AWS when you are done: once the
  app's row is gone, that log line is the only record of the path.
- Renaming an app changes nothing in AWS, and a restored backup keeps each app's namespace.
  An app created after that backup loses its namespace in the restore, and its secrets stay
  in AWS unreachable. A copy of a backup on a second AppCrane reads and writes the same
  secrets: give that AppCrane its own `APPCRANE_SECRETS_APP_PREFIX`.
- AWS asks for no more than one `PutSecretValue` per secret every 10 minutes, sustained.

## App audit events (an app writes its own audit trail)

A hosted app's server can record what happened inside the app (an invoice
paid, a document shared, a role changed) in AppCrane's audit store. The events
are kept apart from AppCrane's own audit log, labelled as written by the app,
sealed into the tamper-evident audit chain, and kept for the platform's
retention window (365 days by default).

1. Register each action on the app first: app page > Audit events > Event
   types (owner or app admin). An unregistered action is refused with 422
   `UNREGISTERED_ACTION` unless the owner turns on accepting them, in which case
   the event is flagged `unregistered`.
2. From the app's **server** (never the browser), POST one event per call:

```
POST ${CRANE_INTERNAL_URL}/api/service/audit/events
X-AppCrane-Service-Token: ${APPCRANE_SERVICE_TOKEN}
Content-Type: application/json

{
  "action": "invoice.paid",
  "occurred_at": "2026-11-21T10:00:00Z",
  "targets": [{ "type": "invoice", "id": "inv_123", "name": "Invoice 123" }],
  "context": { "location": "203.0.113.9", "user_agent": "Mozilla/5.0" },
  "metadata": { "amount": 120, "currency": "EUR" },
  "idempotency_key": "invoice-paid-inv_123",
  "identity": { "x-appcrane-user-id": "...", "x-appcrane-identity-ts": "...", "x-appcrane-identity-sig-v2": "..." }
}
```

- `CRANE_INTERNAL_URL` and `APPCRANE_SERVICE_TOKEN` are injected on every
  deploy. The path is internal only: a request through the public domain is
  refused, and a personal API key is not accepted.
- The event always belongs to the app whose token sent it.
- **Actor.** To name the signed-in user, forward the `X-AppCrane-*` headers the
  request arrived with in `identity`. AppCrane checks the signature against the
  app's own identity secret (at most five minutes old) and records that user.
  Leave out both `actor` and `identity` and the actor is the app itself. An
  `actor` of your own (for example `{ "type": "customer", "id": "c-9" }`) is
  stored as reported and shown as unverified. The types `user` and `app` are
  reserved.
- **Limits.** Body 32 KB; metadata 4 KB, 3 levels deep, 50 keys per object; 20
  targets; `occurred_at` at most 5 minutes ahead and 90 days back; 600 events a
  minute per app (429 with `Retry-After`).
- **Retries.** Send the same `idempotency_key` (or an `Idempotency-Key`
  header): the same event gives 200 `deduped: true` and one row; reusing the
  key for a different event is a 409 `IDEMPOTENCY_CONFLICT`.
- The node-react and python-fastapi starters ship a helper:
  `auditEvent(action, { req, targets, metadata })` in `server/audit.js`,
  `audit_event(action, headers=request.headers, ...)` in `app/audit.py`.

Reading: owners and app admins see the app's events (filters for action or a
prefix ending in `.`, actor, target and time, plus CSV / JSON export) on the
app page, or with `appcrane_get_audit(slug, source: "app")`. Platform admins
see every app's events under Settings > Security.

Streaming: the app owner can send the app's events to their own SIEM (HTTPS
presets for generic webhook, Splunk HEC, Datadog, Elastic, Sumo Logic and
Sentinel; syslog over TLS; S3 / R2 export). The destination must be a public
address and TLS is always verified. Credentials are stored encrypted and shown
masked. A platform admin can turn owner streams off for the whole platform.

## Keeping ENCRYPTION_KEY in systemd encrypted credentials

For hosts without AWS. AppCrane must run as the systemd unit `appcrane` (systemd 250+).

1. `sudo systemctl stop appcrane`
2. `sudo crane secrets migrate --provider systemd-creds --dry-run` shows the credential, the drop-in and the .env change.
3. `sudo crane secrets migrate --provider systemd-creds` backs .env up to /var/backups/appcrane (root, 0600), seals the key with `systemd-creds encrypt` (value on stdin), decrypts it back and compares, writes /etc/systemd/system/appcrane.service.d/credentials.conf (`LoadCredentialEncrypted=appcrane.ENCRYPTION_KEY:/etc/credstore.encrypted/appcrane.ENCRYPTION_KEY`), runs daemon-reload, and only then removes the key from .env. It prints the rollback steps.
4. `sudo systemctl start appcrane`. The log shows `platform secret loaded (keys: ENCRYPTION_KEY)`.
5. Keep an offline copy of the key (`sudo systemd-creds decrypt --name=appcrane.ENCRYPTION_KEY /etc/credstore.encrypted/appcrane.ENCRYPTION_KEY -`), then `sudo shred -u` the .env backup. The credential opens only on this host: losing /var/lib/systemd/credential.secret, or the disk, without that copy loses every encrypted value.

The boot fails closed: no CREDENTIALS_DIRECTORY, a missing appcrane.* credential, a name off the allowlist, or a different value in .env stops it; it never falls back to .env. If the credential file itself is missing, systemd refuses the unit (status 243/CREDENTIALS). `sudo crane secrets status` lists the drop-in, the credential files, the keys a boot would load and keys still in .env. `sudo crane rotate-key` (AppCrane stopped) seals the new key as a new credential and never writes it to .env. App secret references (`secretsmanager:<NAME>`) need the AWS provider.

Rollback: stop the unit, `sudo install` the .env backup back with its old mode and owner, remove the drop-in, daemon-reload, start.

## Require SSO sign-in

`auth_sso_only` is on unless a platform admin turns it off, and it takes effect only while an SSO provider (OIDC or SAML) is enabled. In force, the IdP is the only way to a dashboard session: password login, the MFA second step, setting or changing a password (by session or by personal API key), and admin password resets answer `403 SSO_REQUIRED`, each audited as `sso-required-refused`. API keys, MCP keys, OAuth access tokens and app sign-in keys are API credentials and keep working; none of them creates a session. Migration 170 sets the switch on wherever a provider is enabled. Sessions already issued stay valid until they expire.

Without an AppCrane Pro licence no provider counts, so it is never in force (see the next section).

Break-glass (IdP down): on the AppCrane host, from the install directory, run `crane sso enforce off`. It writes the setting straight into the database (no network request, so it needs host access) and audits `sso-enforce-cli`. Run `crane sso enforce on` once the IdP is back; `crane sso enforce status` shows the stored switch and whether it is in force.

## Single sign-on needs an AppCrane Pro licence

Since v2.189.0, sign-in through an outside identity provider is licensed: OIDC (Google, Microsoft, Okta or any discovery URL), SAML and SCIM provisioning. A trial and the 14-day grace after expiry count as a licence. Without one:

- the sign-in page shows no SSO button (`GET /api/auth/oidc/config` and `/api/auth/saml/config` answer `enabled: false, reason: "unlicensed"`), and `/api/auth/{oidc,saml}/start` and `/callback` send the browser back to `/login?sso_error=unlicensed` (or `saml_error`) with "Single sign-on needs an AppCrane Pro licence"; the IdP is never contacted;
- saving OIDC, SAML or SCIM settings, the OIDC connection test, a new SCIM token, and an IT setup link's OIDC/SAML/SCIM change answer `402 PRO_REQUIRED`; the SCIM API answers 402 to its token, so the IdP can neither create nor deactivate people here: deactivate leavers under Users;
- "Require SSO sign-in" is not in force, whatever its switch says, so password sign-in with two-factor works for everyone; step-up asks for the TOTP code or the password, never an IdP re-login.

Free, always: AppCrane's own sign-in (password and two-factor, API keys, MCP keys and OAuth tokens), the sign-in in front of every app with its `X-AppCrane-*` identity headers, custom-domain sign-in, the SCIM group-to-app mapping (so access can always be taken away), MCP OAuth and ID-JAG. Saved SSO settings are kept and work again as soon as a licence is added (Settings → Security → AppCrane licence).

Getting in without SSO. Accounts SSO created have no AppCrane password. Each of these paths already exists; none bypasses sign-in:

1. **A platform admin sets one**: Users → the person → Set password (`PUT /api/users/:id/password`). Their sessions end; they sign in with the new password (and set up two-factor if the policy asks).
2. **The person has an API key** (Settings → Account, or issued by an admin): on the sign-in page, "Have an API key? Sign in with it once and set a password". With `APPCRANE_PRIVATE_API_PORT` set, a personal key works only on the private port, so open the sign-in page there.
3. **A platform admin with no password and no other admin to ask**: on the AppCrane host, from the install directory, `crane regenerate-key --email <their e-mail>` prints a new API key (it replaces their old one), then path 2. Run it as the checkout's owner, never under sudo.

There is no password reset by e-mail. `crane sso enforce status` says when a provider is saved but off for want of a licence.

## Embedding needs an AppCrane Pro licence

Since v2.190.0, embedding is licensed. It means three things: other websites showing an app in a frame through the app's own "Allowed embedders" (`frame_ancestors`), the Launcher API (`GET /api/launcher`), and AppCrane's sign-in page opening inside another site's frame. A trial and the 14-day grace after expiry count as a licence. Without one:

- an app's `frame_ancestors` is not applied: the app is served with AppCrane's default framing policy (the platform's same-site default from Settings → Security → "App embedding", or the app's own headers), so an outside site's frame of it comes up blank. A value that holds the `'none'` opt-out still applies as `'none'`, so an app you locked down is never opened up. Apps still open directly;
- `GET /api/launcher` answers `402 PRO_REQUIRED` (after the token check: a missing or bad token is still 401);
- `/login`, `/launch`, `/applications` and the sign-in redirect in front of apps keep `X-Frame-Options: SAMEORIGIN`, so sign-in does not open inside another site's frame. Full-page sign-in works, and a person already signed in still sees a same-site embedded app;
- setting a new "Allowed embedders" list (`PUT /api/apps/:slug`, `appcrane_update_app`) answers `402 PRO_REQUIRED`. Clearing it, setting a bare `'none'`, or sending the value already saved is allowed. The app page and the Manage table say the list is saved but not applied, and `appcrane_get_app` reports `frame_ancestors_in_force: false`.

Free, always: the platform's same-site embedding default, the dashboard's own app frames and app tabs, AppCrane's own app launcher (`/launch`), and opening any app directly. Saved lists are kept. When a licence is saved or removed, AppCrane re-applies Caddy at once; when it lapses or returns by time alone (expiry, end of grace) a check every 5 minutes re-applies it, so framing headers follow the licence within minutes.

## Capability approvals, step-up and scoped credentials

- **Capabilities.** Some settings need a platform admin's approval first:
  auth bypass paths, headless, public visibility, TCP ports, outbound e-mail,
  an external secret store connection, a custom domain without AppCrane
  sign-in, egress hosts and `connection:<name>`. A managed database and the LLM
  gateway are self-service unless a platform admin switched approval on. A
  write that needs one fails and names the capability. Ask with
  `appcrane_request_capability` (slug, capability, scope, reason) and check it
  with `appcrane_list_capability_requests`. No tool can approve: a person
  decides on the Capability approvals page. Do not retry the write until the
  request shows `approved`.
- **Step-up.** An error starting `STEP_UP_REQUIRED` means the action (reveal a
  production secret, delete an app, security settings, ...) needs a person who
  signed in within the last few minutes. Your key cannot do that. Give the user
  the URL in the message, ask them to confirm there, and retry within the
  window it states. Do not look for another route to the same action.
- **Scopes.** A key or OAuth connection may be limited to a blueprint (a set
  of `mcp:*` scopes and, optionally, apps). A tool outside it is refused and
  is not listed; ask the user to widen the blueprint rather than switching keys.
- **Limits picked when connecting.** An error saying "this connection was
  limited to" or "is for sandbox only" means the person chose that on the
  approval screen. If the task needs more, tell them what and why; they
  disconnect, connect again and pick it there. Do not look for another route.

## Launcher for another app

Needs an AppCrane Pro licence since v2.190.0 (without one `GET /api/launcher`
answers `402 PRO_REQUIRED`; see "Embedding needs an AppCrane Pro licence").

A company web app where people already sign in through the company IdP (the
"hosting app") can show a launcher of the AppCrane apps each person may open:
`GET /api/launcher` answers `{ user: {name, email}, apps: [{slug, name,
description, url, icon}] }`, sorted by name. `url` is the production address the
dashboard opens; `icon` is a `data:` URI (null when none or over 64 KB; show it
with `<img>`). The list is the apps sign-in would let the person into in
production (member, or public app), with a live production release; a platform
admin sees their own and public apps, not every app.

1. Register the hosting app as a **confidential** OAuth client
   (`/oauth/register`, `client_secret_basic` or `client_secret_post`). A platform
   admin approves it under MCP OAuth settings.
2. Create a blueprint holding **only** `mcp:launcher` ("App launcher") and pin it
   to the client. Every token the client gets is then limited to it.
3. Per request, the hosting app's backend exchanges the person's IdP token for an
   ID-JAG at the IdP (token exchange, audience = this AppCrane, resource =
   `https://<crane>/api/mcp`), then redeems it at `/oauth/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`. ID-JAG needs
   `CRANE_DOMAIN`, an OIDC IdP and "ID-JAG" turned on. The authorization-code
   flow works too, with the person approving once.
4. Call `GET /api/launcher` with `Authorization: Bearer <access token>`.

The person is whoever the token was issued to. Never send a username or email
to pick the person: there is no such parameter. A token with only
`mcp:launcher` is refused on `/api/mcp` and on every other API path, and a
token that does not name it is refused here: full `mcp` access alone does not
open the launcher. Hidden apps are not listed, as on the portal. Keep the client secret and tokens on the
backend; never hand them to the browser.

## Per-app access management

The five tools that replace the old `/users` dashboard for an agent doing
access work:

| Tool | Purpose |
|---|---|
| `appcrane_list_app_members(slug)` | Who has access to this app + their role (owner/admin/user/viewer/none) |
| `appcrane_grant_app_access(slug, user, role)` | Add or upgrade. `user` accepts id, email, or username |
| `appcrane_revoke_app_access(slug, user)` | Remove entirely. Refuses to remove the last owner |
| `appcrane_list_access_requests(slug?)` | Pending end-user "Request access" submissions |
| `appcrane_approve_access_request(request_id, role)` | Grant + close the request |
| `appcrane_deny_access_request(request_id, reason)` | Close with audit-trail reason |

The three below are a **different system**: the roles an app defines for itself
(`approver`, `auditor`…). They confer nothing on AppCrane — no deploy, no env, no
delete — and are only handed to the app to enforce. Reach for
`appcrane_grant_app_access` above when you mean platform power, and for these
when you mean an app's own label. See the onboarding guide for the wire contract.

| Tool | Purpose |
|---|---|
| `appcrane_list_app_roles(slug)` | The roles this app defines + which members hold each |
| `appcrane_create_app_role(slug, key, label, description?)` | Define a role. Grants it to nobody. Owner/admin of the app |
| `appcrane_set_user_app_roles(slug, user, keys)` | Replace that user's whole set. `keys: []` clears it |

All require platform_admin OR admin/owner of the target app.

## Tile icons

`public/icon.png` in the repo gets auto-picked up on every deploy and shown
on every surface (Dashboard tile, Launcher cards, Manage table, frame
topbar, legacy /portal). PNG/SVG/WEBP/JPG/GIF accepted, 500KB cap.

For mid-flight changes without a redeploy: `appcrane_set_app_icon(slug,
format, base64)`. Accepts data-URL prefix or bare base64.

## Enhancement-request lifecycle

End users file "Request enhancement" submissions through the in-app
request modal. Agents work them via:

- `appcrane_list_requests(slug, bucket?)` — bucket is `new` / `selected` /
  `planning` / `in_progress` / `done`
- `appcrane_set_request_status(id, bucket)` — move through the funnel

The bigger plan-then-build flow happens elsewhere; this just exposes the
queue so an agent can triage.

## Per-app origins (platform setting)

Off by default. Every app is then a path on the platform host, so all apps and
the dashboard share one browser origin: one app's script can call another app
as the visitor, and can read the dashboard's stored session. Paths do not
separate origins; hosts do. Turning this on gives each app its own host:

- production `https://<slug>.<isolation domain>/`, sandbox
  `https://<slug>-sandbox.<isolation domain>/`;
- the platform host keeps the dashboard and the API, and its `/<slug>...` and
  `/<slug>-sandbox...` paths become 308 redirects to the app's host (same path
  and query), so existing links and bookmarks keep working;
- on the app's host the `/<slug>` (or `/<slug>-sandbox`) prefix is stripped
  before the request reaches the container, so `APP_BASE_PATH` is unchanged and
  apps need no redeploy or restart;
- `/api/me` and `/api/directory` still answer from the browser on the app's
  host, for that host's app; other `/api/...` paths there go to the app;
- AppCrane's cookies (`cc_token`, `__Host-cc_token`, `__Host-cc_app`) are
  stripped before any request reaches an app container, as are client-sent
  `X-AppCrane-*` headers;
- visitors are signed in on an app's host by a one-time handoff from the
  platform host into a host-only cookie valid for that one app and environment
  (onboarding guide: "Per-app origins").

**Turning it on.** In the dashboard's Settings, or as a platform admin
`PUT /api/settings/isolation` with `{ "domain": "apps.example.com" }`
(`GET` returns the current values and `enabled`). These keys cannot be written
through `PUT /api/settings/<key>`. An empty `domain` turns it off. Refused:

- a domain equal to the platform host;
- a domain the platform host sits directly under (platform `crane.example.com`
  with domain `example.com` would make the platform host the app "crane") —
  use a dedicated subdomain such as `apps.example.com`;
- any domain while `CRANE_DOMAIN` is not set.

Every change is written to the audit log (`app-isolation-change`, from and to)
and reloads Caddy.

**DNS.** One wildcard record, `*.<isolation domain>`, pointing at this server
(A/AAAA, or a CNAME to the platform host).

**TLS — pick one.**

- A wildcard certificate: set `tls_cert_file` and `tls_key_file` together (both
  or neither) to the paths of a certificate and key for `*.<isolation domain>`.
  AppCrane checks that both files exist and are readable when you save; Caddy
  must be able to read them too.
- On-demand TLS (both left empty): Caddy obtains a certificate for each app
  host on its first visit, after asking AppCrane whether that host belongs to
  an existing app; any other name under the domain is refused. Ports 80 and 443
  must be reachable, and every app has two hosts, so this is one certificate
  per app host.

**Use a domain under the platform's own registrable domain** (for a platform at
`crane.example.com`, something like `apps.example.com`). The dashboard opens
apps in a frame; when the app's host is on another site, browsers treat that
frame as third-party and block its cookies, so a framed app cannot keep its
sign-in (in its own tab it works). Saving such a domain is allowed and returns
a `warning` saying so.

**Everyone signs in again once.** With per-app origins on, the platform session
cookie becomes `__Host-cc_token` (an app host under the platform's domain can
set a cookie for that domain, but never a `__Host-` one), and the old
`cc_token` is no longer read. Turning the setting on — or back off — signs
every dashboard user out once. API keys are unaffected.

**Custom domains** are unaffected by this setting. Separately, an app owner can
set `custom_domain_auth` on an app (`appcrane_set_app_meta` or
`PUT /api/apps/<slug>`) to put the normal AppCrane sign-in, through the same
handoff, in front of its custom domain; it works with per-app origins on or off.

## Personal API keys on a private port (`APPCRANE_PRIVATE_API_PORT`)

An operator setting in `.env`, not an MCP tool. Set (e.g. `8443`), Caddy adds a
second site for the platform host on that port with the same certificate, and
personal user keys (`dhk_user_*` / `dhk_admin_*`) are refused with 403
`USER_KEY_PRIVATE_PORT_ONLY` on 443 and on every app host: REST, git over
HTTPS, `/api/identity/verify`, and MCP called with a user key. They work on
`https://your-crane-host:8443`. MCP keys (`dhk_mcp_*`), MCP OAuth, dashboard
sessions, SSO, Crew tokens and webhooks are unaffected, so this MCP connection
keeps working on 443 when it uses an MCP key or OAuth. If a call answers
`USER_KEY_PRIVATE_PORT_ONLY`, the client is using a personal key on the public
address: switch it to an MCP key, or point it at the private port from inside
the SDP/VPN.

Operator checklist: open the private port only to the SDP/VPN (firewall or
security group), keep Node's own `PORT` (5001) closed to the outside (requests
that reach it directly are not refused; loopback and app containers use it),
restart AppCrane so it regenerates and reloads the Caddy config, and check
`GET /api/api-key-policy` (`private_api.configured`). Refusals are audited as
`user-key.public-refused`, once per user per hour.

## Deploys: production vs sandbox

- `appcrane_deploy(slug, env="sandbox")` — default. Always start here.
- `appcrane_deploy(slug, env="production")` — only after explicit user
  approval. Production deploys are user-visible immediately.

## Constraints worth remembering

- **Vite apps:** `base: process.env.APP_BASE_PATH || './'`. Never `'/'`.
  AppCrane does NOT inject `APP_BASE_PATH` at build time.
- **Custom Dockerfile:** `EXPOSE` must match `deployhub.json` port (default 3000).
  No `VOLUME /data` (AppCrane mounts it). No `ENV DATA_DIR` (AppCrane injects).
  Must end with `USER <non-root>`.
- **Port:** the app must `process.env.PORT || 3000`.
- **Supply-chain verify:** after clone, AppCrane cross-checks the local HEAD
  SHA against GitHub's claim for the deploying branch. Mismatch = refused
  deploy. Toggleable via `supply_chain_verify_enabled` setting.
- **Self-update:** v2.5.9+, only `platform_admin` can pull AppCrane updates.

## Working principles

1. **One MCP tool call per intent.** Don't shell out, don't try to compose
   the platform yourself.
2. **Surface failures, don't loop on them.** When a tool errors, show the
   user the error and ask before retrying. No silent recovery.
3. **Sandbox first.** Promote to production only after the user says so.
4. **Cite the tool that grounds your action.** Telling the user "I'm calling
   `appcrane_deploy slug=portal env=sandbox` because you asked me to ship
   the changes" is honest and reviewable.
5. **End every workflow with the URL + one-line summary.** "Live at
   {{HOST}}/myapp-sandbox; v0.1.2; commit `abc1234`; health green."

## When in doubt

`appcrane_list_apps` to see what you have. `appcrane_get_app(slug)` for any
single app's full state. `appcrane_get_guide(topic="onboarding")` if you're
about to onboard a new one.

## Complete MCP tool reference

Every `appcrane_*` tool, grouped by purpose. The authoritative input schema for each is on the tool itself (your MCP client shows it) — this is the at-a-glance index.


### Values kept in Vault, Infisical, 1Password or AWS SSM

An env var can also hold a reference to an outside secret store. AppCrane reads
the value at each deploy and restart and keeps only the reference; a reference
it cannot read fails the deploy.

```
ref+vault://<mount>/<path>#<key>                  HashiCorp Vault KV (v2 or v1), one key
ref+infisical://<project>/<env>[/<path>]#<NAME>   Infisical secret
ref+op://<vault>/<item>[/<section>]/<field>       1Password secret reference
ref+awsssm:///<param/name>[#<json key>]           AWS SSM Parameter Store, decrypted
```

Add `?connection=<name>` before the `#` to pick a named connection; otherwise the
app's own connection for that store is used, else the platform's. Set it like any
value: `appcrane_set_secret(slug, env, key, value="ref+vault://kv/myapp/db#password")`.
`appcrane_get_secret` reports `source` (`vault`, `infisical`, `onepassword`, `aws_ssm`).

Connections hold the address and credential, encrypted and never returned:
platform connections at `/api/secret-connections` (platform admin; each must be
limited by a `path_prefix` containing `{slug}` or an `allowed_apps` list) and an
app's own at `/api/apps/:slug/secret-connections` (the app's owner).
### Discovery & info

| Tool | What it does |
|---|---|
| `appcrane_list_apps` | List all AppCrane apps the current user has access to |
| `appcrane_get_app` | Get detailed info for a single app: URLs, current versions per environment, recent deployments, and health state |
| `appcrane_get_health` | Fetch the deployed app's health endpoint server-side, bypassing AppCrane's auth proxy |
| `appcrane_get_logs` | Get recent runtime logs from a running app container (docker logs) |
| `appcrane_get_deploy_log` | Read the deploy/build log for a specific deployment — the output that came out of clone / npm install / docker build / health-validate, BEFORE the ... |
| `appcrane_list_releases` | List the deploy/release history for an app + env, newest first — each release is id, version, commit, status (live / rolled_back / failed / pending... |
| `appcrane_top_apps` | Top apps by distinct active users in a lookback window |
| `appcrane_top_users` | Top users by distinct apps opened in a lookback window |

### Deploy lifecycle

| Tool | What it does |
|---|---|
| `appcrane_deploy` | Trigger a deployment — this IS how you "update an env to the latest" |
| `appcrane_wait_deploy` | Block until a deployment reaches a terminal state (live / failed / rolled_back), then return its final status |
| `appcrane_rollback` | Roll an env back to a prior release |
| `appcrane_promote` | Promote the current live SANDBOX release to production — the gated sandbox→prod path |
| `appcrane_list_cron` | List an app's scheduled jobs: its deployhub.json `cron` array and the `crons` of its vercel.json (after the most recent deploy) |
| `appcrane_run_cron_now` | Trigger a scheduled cron job RIGHT NOW, regardless of its schedule |
| `appcrane_list_app_errors` | Errors the app's server logged, grouped: message, stack, count, first and last seen |
| `appcrane_set_app_error` | Mark an app error fixed (it returns if it happens again) or ignore it |
| `appcrane_check_resource_limits` | Which containers are NOT running with their configured CPU/RAM? Admin only |

### Platform operations (platform admin)

`--memory`, `--cpus` and a port publish are all `docker run` flags: changing one
rewrites the database row and nothing else until the container is **recreated**.
A container created before the change keeps running without it, and every other
surface reports the *configured* value. `appcrane_check_resource_limits` is what
tells the two apart — `state: not_applied` on memory means no limit at all, so
that container can take the whole host.

An app's RAM setting is its **max** (`--memory`, no swap). AppCrane also gives
the container a **guaranteed** amount of half that (`--memory-reservation`),
derived, never set separately. Memory admission counts the guaranteed halves,
not the maxes, so an app can burst toward its max only while the server has
memory free. The burst room is shared and not promised: containers have no
swap, so several apps bursting at once can still end in a kernel OOM kill.
Coder, auto-patch and managed database containers get no guaranteed amount and
are counted at their full cap.

**Backups need an AppCrane Pro licence (v2.187.0).** Without a valid licence
(a trial and the 14-day grace after expiry count as valid) the server takes no
backups at all: the nightly local archive and the off-site upload are skipped,
and "Back up now" (per app, local, off-site, MCP `appcrane_run_backup_now`) is
refused with 402 `PRO_REQUIRED`. Job Health shows the two backup rows and the
off-site copy check as disabled with the notice "Backups need an AppCrane Pro
licence", not failing, and no failure mail is sent. Restoring, listing and
downloading existing backups stay free, so a server whose licence lapses keeps
its data. The saved configuration is kept and resumes once a licence is added
in Settings → Security. Per app, "Include in backups" (on by default, owner or
platform admin, `PUT /api/apps/<slug>/backup-settings`) leaves an app's /data,
volumes, database dumps and repository out of both schedules and refuses its
Back up now (409 `APP_EXCLUDED_FROM_BACKUPS`); deployhub.db and .env are always
backed up, and the archives' manifests list the app in `excluded_apps`.
Internal safety copies (pre-update snapshots,
auto-patch database dumps, key-rotation and import backups) and the manual
full-data export are not backups in this sense and never need a licence.

Off-site backup has existed since v2.21.9 and is a no-op until a bucket and
credentials are entered, which made it easy to believe there was no backup
feature at all. These make the state answerable without opening Settings:

**Two schedules, and they answer different questions.** The LOCAL one is on by
default: every night it writes `deployhub.db` and `.env` to
`DATA_DIR/backups/local` and keeps the newest seven. It covers a corrupted,
deleted or badly-restored database — not app icons, per-app `/data`, declared
volumes, repositories or images, and not the loss of the host, because it sits
on the same disk. The OFF-SITE one is the only thing that survives the host, and
it uploads nothing until someone configures it. So `appcrane_get_backup_status`
reports `off_site.has_off_site_copy` first, and when it is false every surface
says **"No off-site copy — everything AppCrane knows lives on this host."**
Relay that sentence; do not summarise it away, and never present the local
archive as the copy. A stored bucket with the schedule off, and an enabled
schedule that has never finished, are both `has_off_site_copy: false`.

| Tool | What it does |
|---|---|
| `appcrane_get_backup_status` | Is off-site backup configured, enabled, and when did it last actually run? Never returns the secret |
| `appcrane_set_backup_config` | Set bucket / region / prefix / endpoint / key / schedule. Refuses to enable an incomplete config |
| `appcrane_run_backup_now` | Run it immediately to prove the credentials work, rather than finding out at 03:00. |

The off-site upload covers `deployhub.db`, `.env`, icons and appdata; the local
nightly archive covers `deployhub.db` and `.env` only. Either one is a copy of
every secret AppCrane holds. Treat the destination bucket accordingly — and the
local archives too, which is why `GET/PUT /api/settings/backup/local` and
`POST /api/settings/backup/local/run` are platform-admin only, like all three
tools above, and why the secret access key is write-only and better entered in
Settings → Backup than passed through an agent.

### App management

| Tool | What it does |
|---|---|
| `appcrane_create_app` | Register a new app in AppCrane from a GitHub repository |
| `appcrane_create_managed_app` | Create a new app using AppCrane's GitHub service-account — the platform creates a repo on the configured org/user, owns it, and the agent works aga... |
| `appcrane_update_app` | Patch fields on an existing app |
| `appcrane_set_app_meta` | Set an app's category, visibility, auth_mode, and/or auth_bypass_paths — the owner self-service fields (same controls the dashboard Launcher expose... |
| `appcrane_set_app_icon` | Set the tile icon for an app (shown on the Dashboard, the Launcher cards, the Manage table, and the frame topbar) |

### Env & files & data

| Tool | What it does |
|---|---|
| `appcrane_get_secret` | App owner or platform admin. List env vars with MASKED values (preview + fingerprint) — safe for chat. A Secrets Manager reference shows its reference text |
| `appcrane_reveal_secret` | App owner or platform admin. Reveal ONE env var's plaintext by key (lands in transcript; audited). A Secrets Manager reference returns the reference text, never the AWS value |
| `appcrane_set_env` | Set or update an environment variable on an app |
| `appcrane_set_data_blob` | Write a blob directly to the app's persistent /data volume on the host — single hop, no container round-trip, no GitHub round-trip, no inline size ... |
| `appcrane_ls` | List files inside a running app container at a specific path |
| `appcrane_cat` | Print the contents of a file inside a running app container |
| `appcrane_push_staged_file` | Move a previously-staged file (uploaded via POST /api/files/staged) into a running container at a path under /app or /data |
| `appcrane_deploy_artifact` | Deploy a release from a staged bundle (.zip/.tar.gz/.tgz) instead of from git. Identified by a SHA-256 AppCrane computes over the bytes, recorded as `commit_hash = sha256:<digest>` |
| `appcrane_stage_from_url` | Have AppCrane download a file and stage it. The cheap path for artifacts — bytes never enter the agent's context |
| `appcrane_stage_upload_url` | One-shot upload URL + token + ready curl for a LOCAL file (agent with a shell). No API key in the command; single use, 10 minutes, bound to size and SHA-256 |
| `appcrane_stage_chunk` | Upload one part of a SMALL file over MCP. Max 8 parts; the model emits every byte |
| `appcrane_stage_assemble` | Join the parts into a staged file and return its token, verifying the whole-file SHA-256 |
| `appcrane_rename_app` | Rename an app's slug. Not destructive — history, env vars, ports and grants key off the app id |
| `appcrane_scan_report` | CVE findings for an app, or across the fleet (scoped to apps you can see) |
| `appcrane_scan_app` | Scan one app's dependency manifests against OSV now, instead of waiting for the daily pass |
| `appcrane_platform_policy` | Read or set the platform levers: ban public apps, require security scans (platform admin) |
| `appcrane_push_to_managed_app` | Push a batch of files to a managed app's AMC_<slug> repo, authenticated server-side via AppCrane's service-account credential. `deletions: [path]` removes files in the same commit (Crane-hosted repos only). Push every file of a change in ONE call: each push is one commit and one deploy, and a push that lands while the app is still deploying is queued and deployed once when that deploy ends (`auto_deploy.action: deploy_queued`). Results may carry `advice` on how you deploy; act on it |
| `appcrane_get_app_context` | Read the operator notes injected into every coder dispatch for an app (app admin/owner) |
| `appcrane_append_app_context` | Add a note to those operator notes — the default, because it cannot destroy what someone else wrote |
| `appcrane_set_app_context` | REPLACE those notes wholesale; reports how many bytes it discarded |

### Access control

| Tool | What it does |
|---|---|
| `appcrane_list_app_members` | List every user who has access to an app, with their per-app role (owner / admin / user / viewer / none) |
| `appcrane_grant_app_access` | Grant a user access to an app at a specific per-app role |
| `appcrane_revoke_app_access` | Remove a user's access from an app entirely |
| `appcrane_request_capability` | Ask a platform admin to approve a capability for an app (owner or app admin), with a scope and a reason |
| `appcrane_list_capability_requests` | An app's capability policy, grants and open requests; without slug, the queue you can see |
| `appcrane_list_access_requests` | List pending access requests — enhancement_requests rows whose message starts with "Access request for app …" (the portal's Request-access button p... |
| `appcrane_approve_access_request` | Approve a pending access request: grants the requester access to the app at `role` (default "user") and marks the enhancement_request as done |
| `appcrane_deny_access_request` | Deny a pending access request: marks the enhancement_request as done WITHOUT granting access |
| `appcrane_list_app_roles` | List the roles an app defines FOR ITSELF (approver, auditor…) and which members hold each. Not AppCrane permissions — the app enforces them |
| `appcrane_create_app_role` | Define a new app-defined role. Grants it to nobody; confers nothing on the platform. Owner/admin of the app |
| `appcrane_set_user_app_roles` | Replace the whole set of app-defined roles a user holds on one app. Does not touch their AppCrane per-app tier |

### Requests & guides

| Tool | What it does |
|---|---|
| `appcrane_list_requests` | List enhancement requests filed against an app via the AppCrane intake form |
| `appcrane_set_request_status` | Move a request through the lifecycle: triage → in_progress → shipped → validated |
| `appcrane_get_guide` | Fetch the latest AppCrane playbook on a given topic |
