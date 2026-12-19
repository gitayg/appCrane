# AppCrane inventory: shipped capabilities, backlog, in-flight work

Scope: local files only, read 2026-11-20 against the working tree on `main` (last commit v2.140.0; release-notes.json tops out at 2.140.1; 121 release-note keys). No web research. Citations are local file paths (relative to the deployhub repo unless absolute). GUIDE.md does **not** exist in this repo.

Short labels used below for sources:
- [README] = `README.md` (908 lines, very long lines; "Features" section lines 62-262)
- [CLAUDE] = `CLAUDE.md`
- [RN] = `release-notes.json`
- [ROUTES] = `server/routes/` directory listing
- [SVC] = `server/services/` directory listing
- [SNAP] = `server/services/mcpCatalog.snapshot.json` (count 74)
- [BL-REPO] = `BACKLOG.md` (in repo; considered-and-rejected decisions log)
- [BL-GLOBAL] = `~/.claude/backlogs/appcrane.md` (9 items)
- [BL-MEM] = the project memory backlog `memory/project_backlog.md` (same content as `.../tool-results/bl1bildjx.txt`)
- [MT] = memory `project_multitenancy.md`
- [LG] = memory `project_local_git_managed_repos.md`
- [GITHTTP] = `server/routes/gitHttp.js`
- [SESSION] = this session's transcript excerpt (`.../tool-results/bshef2d36.txt`), task brief "PART 2: BUILD git push to AppCrane"

## 1. What capabilities are shipped (grouped by area)?

### Takeaway
AppCrane is a broad, single-host, self-hosted PaaS: Docker per app with production+sandbox, auto-HTTPS via Caddy, git/upload/artifact deploys with Nixpacks and generated Dockerfiles, managed Postgres/MariaDB/MongoDB/Redis, local git hosting (clone/fetch only), full SSO/SCIM/MFA, per-app roles, encrypted secrets with optional AWS Secrets Manager/systemd-creds, 74 write-capable MCP tools, an A2A agent hub (Crew), an in-platform AI coder, request intake, SOC 2 evidence features, backups to S3/R2/MinIO with restore drills, dependency/image scanning with auto-patch, SIEM streaming and an LLM gateway. Many "competitor-inspired" ideas from mid-2026 are now shipped (managed DBs, staged uploads, delete/audit MCP tools, buildpack-style builds, Vercel cron import, adopt-from-Lovable/Bolt/v0).

### Cited Findings

**Deploy / build**
- Every app runs in its own Docker container; zero-downtime deploys (start new, health check, swap, drain old) — [README] lines ~119, 193
- Rollback in seconds (symlink releases, keeps last 5; previous image kept so rollback restarts instead of rebuilding) — [README] Features
- GitHub webhook auto-deploy on push (HMAC-verified); GitHub App webhook; 5-minute PR poller still listed as a Job Health job — [README] Features; [ROUTES] `githubAppWebhook.js`, [SVC] `githubPoller.js`
- Deploy-on-push for local managed repos; pushes queue behind a running deploy of the same app/env (2.134.0) — [README] Features
- Builds without a Dockerfile: auto-generated Dockerfiles for Node (Node 22 default, `node_version`) and PHP; Nixpacks for Python/Go/Ruby/Rust/static etc. (v2.21.10) — [README] Features; `server/services/nixpacks.js` header comment
- Artifact deploys (`appcrane_deploy_artifact`, commit hash `sha256:`), promote copies the artifact release (2.134.1) — [README] Features
- Deploy integrity (2.140.0): release tree must be exactly the resolved commit before manifest/build/swap; caller-supplied commits must match; lockfile fingerprint per deploy — [README] Features; [SVC] `deployIntegrity.js`, `supplyChain.js`
- Deploy advice for agents in MCP results (`advice[]`, e.g. `single-file-pushes`) (2.134.0) — [README] Features
- Redeploy that would destroy data outside /data asks first (docker diff guard) — [README] Features
- Missing containers auto-redeployed from the same release at boot and every 10 minutes (2.126.0) — [README] Features
- Build CPU/memory caps (`APPCRANE_BUILD_CPUS`, `APPCRANE_BUILD_MEMORY_MB`); container CPU priority (`--cpu-shares` low for apps); memory admission and OOM priority; guaranteed vs max memory — [README] Features (lines ~76-78, 141)
- Per-app container command (argv) and declared volumes — [README] Features
- `vercel.json` crons imported into AppCrane cron at deploy (2.138.0); cron jobs with `appcrane_list_cron` / `appcrane_run_cron_now` — [README] Features; [SNAP]
- Adopt an app (`/adopt`, `appcrane_adopt_app`): Lovable, Bolt, v0, Replit, Figma Make, GitHub repo or zip; reads code without running it and reports framework/build — [README] Features; [SVC] `adopt/` (detect, scaffold, secrets, report…)
- One-click app catalogue (`appCatalog.json`, ~102 `"name"` entries; Catalog page) — [SVC] `appCatalog.json`; `studio-web/src/pages/Catalog.tsx`
- Runtime patching: every build pulls a fresh base image; RCE auto-patch on by default for RCE-class advisories with a published fix — [README] Features
- TCP (layer-4) ingress and dual-plane (`ingress_type: 'dual'`, TCP or UDP data plane) by direct host port publish, not Caddy layer4 — [README] Features; [BL-REPO] Caddy layer4 entries
- Each app on its own address (app isolation, own origin) — [README] Features line 1 of list

**Environments**
- Dual environments per app: production + sandbox, always-on, separate ports — [README] Features
- Promote sandbox to production (`appcrane_promote`); production deploys need `deploy.production` permission — [README] Features; [SNAP]
- "Show Sandbox to users" per-app toggle — [README] Features
- Sandbox never receives production DB credentials; production can reach sandbox DB (`sandbox_url_env`), never the reverse — [README] Features
- Confidential/restricted apps stay sandbox-only until a release check (app intake + data classification) — [README] Features; [ROUTES] `intake.js`, `releaseCheck.js`

**Databases**
- Managed PostgreSQL, MariaDB, MongoDB and Redis per app, credentials injected under the env names the app reads; declared in `deployhub.json`; `appcrane_provision_database` / `appcrane_list_databases` — [README] Features; [SNAP]
- DML-only app login per stage for Postgres/MariaDB; scoped `pg_stat_statements`; TLS with per-app client certificates; Redis per-app cert; failed DB-login alerts — [README] Features
- MariaDB data-at-rest encryption (platform setting, off by default) — [README] Features
- Managed DB backups (nightly dumps) and owner-initiated restore; restores stop the app first — [README] Features
- MongoDB kernel-compatibility check — [README] Features
- Per-tenant SQLite (multitenancy) opt-in: `APPCRANE_TENANT_ROOT`, `appcrane-tenant` helper with per-file migrations, quota, purge on revoke — [README] §4 Identity contract; [MT]

**Storage / files**
- `/data` persistent mount per app, ownership repaired to 1000:1000 each deploy — [README] Features
- Chunked resumable staged uploads (SHA-256 checked) + `appcrane_push_staged_file`, `appcrane_stage_chunk`, `appcrane_stage_assemble`, `appcrane_stage_from_url`, `appcrane_cp` into /data — [README] Features; [SNAP]
- `appcrane_ls` / `appcrane_cat` inside the running container (path-validated) — [SNAP]; [BL-MEM] item D shipped
- Per-tenant storage dir + quota — [MT]

**Auth / SSO / MFA**
- Enterprise SSO: SAML 2.0, OIDC, SCIM provisioning (Okta, Azure AD, Google Workspace) — all in the AGPL build, no license key — [README] "What is actually uncommon" #1 and Features
- Google sign-in and sign-up with admin approval (2.139.0); sign-up rate limit 5/IP/hour; approve requires the email the admin saw — [README] Features; commit 138422bd message
- TOTP MFA with recovery codes, session timeouts; "remember this device" 1-30 days; AppCrane MFA after SSO unless IdP `amr` says MFA (2.140.0) — [README] Features
- Require SSO sign-in (on by default when OIDC/SAML enabled) — [README] Features
- MCP OAuth sign-in (browser sign-in for Claude.ai connectors/Claude Code); OAuth connections have absolute lifetime — [README] Features; [ROUTES] `oauth.js`, `oauthConsent.js`
- API keys expire after 90 days (7-365 configurable), owners e-mailed 14 and 3 days before; personal API keys only on request — [README] Features
- Signed identity headers to apps (`X-AppCrane-*`, `X-AppCrane-Identity-Sig-V2`), `/api/me`, headless apps, path role rules at the gate, sign-in inside an embedded frame — [README] Features and §1-6 Identity contract
- FIPS 140-3 mode (`APPCRANE_FIPS=require`), PBKDF2 passwords — [README] Features

**Roles / access governance**
- Per-app roles (owner/admin/member/user), app-defined roles (`appcrane_create_app_role`, `appcrane_set_user_app_roles`), global admin role retired; platform admins as app owners (2.140.1) — [README] Features, §5; [SNAP]
- Access requests with approve/deny (`appcrane_list_access_requests`, `_approve_`, `_deny_`), Launch page "Request access" cards; people e-mailed on access change — [README] Features; [SNAP]
- Periodic access reviews (SOC 2) — [README] Features; [ROUTES] `accessReviews.js`
- View as role (read-only preview) — [README] Features; [ROUTES] `viewAs.js`
- Operator locked out of app secrets: platform_admin cannot read plaintext of apps not assigned — [README] "uncommon" #4

**Secrets**
- Encrypted env vars (AES-256-GCM); masked by default, audited per-key reveal that alerts owners; production reveal owner/platform-admin only; fingerprints — [README] Features; [SNAP] `appcrane_get_secret`, `appcrane_reveal_secret`, `appcrane_set_secret`
- Stored `.env` files (encrypted), env merge rules — [README]; [LG]
- `ENCRYPTION_KEY` rotation documented (README "Rotating ENCRYPTION_KEY"); key out of `.env` via systemd-creds or AWS Secrets Manager (2.135.0/2.136.0) — [README] §Security, Features; [SVC] `keyRotation/`, `secretsProvider/`
- Release secret scan; old audit rows scrubbed of secrets — [SVC] `releaseSecretScan.js`; [README] Features

**MCP tools (74, from server code and snapshot)** — [SNAP]; extracted with `grep name: 'appcrane_*'` over `server/`
- Apps: `appcrane_list_apps`, `_get_app`, `_create_app`, `_create_managed_app`, `_adopt_app`, `_update_app`, `_rename_app`, `_delete_app`, `_set_app_meta`, `_set_app_icon`, `_get_app_ingress`, `_set_app_ingress`, `_top_apps`, `_top_users`
- Deploy: `_deploy`, `_deploy_artifact`, `_wait_deploy`, `_promote`, `_rollback`, `_list_releases`, `_get_deploy_log`, `_get_health`, `_get_logs`, `_check_resource_limits`, `_memory_budget`, `_platform_policy`
- Code push: `_push_to_managed_app`, `_managed_patch`, `_managed_push_chunk`, `_managed_assemble`, `_push_staged_file`, `_stage_chunk`, `_stage_assemble`, `_stage_from_url`, `_cp`, `_ls`, `_cat`
- Secrets: `_get_secret`, `_set_secret`, `_reveal_secret`
- Access/roles: `_grant_app_access`, `_revoke_app_access`, `_list_app_members`, `_list_app_roles`, `_create_app_role`, `_set_user_app_roles`, `_list_access_requests`, `_approve_access_request`, `_deny_access_request`
- Data: `_provision_database`, `_list_databases`, `_get_backup_status`, `_run_backup_now`, `_set_backup_config`, `_list_cron`, `_run_cron_now`
- Requests/feedback: `_list_requests`, `_set_request_status`, `_submit_feedback`
- Security: `_scan_app`, `_scan_report`, `_get_app_scan`, `_get_audit`
- Agent context: `_get_app_context`, `_set_app_context`, `_append_app_context`, `_get_guide`
- Crew: `_crew_register`, `_crew_roster`, `_crew_who_is_on`, `_crew_send`, `_crew_inbox`, `_crew_reply`, `_crew_rules`
- Plus: per-app "MCP front door" at `/api/mcp/apps/<slug>` exposing a hosted app's own tools with app-scoped OAuth; `github_*` passthrough when `X-Github-Token` is set — [README] Features; MCP server instructions

**Requests / feedback**
- Request intake (`enhancement_requests`), element picker, Request button on every app, request pages `/requests/<id>`, done-note e-mail, recipient routing (admins → owners → platform admins, 2.140.1) — [README] Features; working-tree change in `server/services/requestNotify.js`
- Send requests to the in-platform coder; requests treated as untrusted data — [README] Features
- One request per vulnerable dependency — [README] Features
- AppStudio: request → plan you approve → (GitHub-backed) code on sandbox; (Crane-hosted) analysis that files a request — [README] Features; [BL-MEM] 2026-09-13 note
- Coder: per-app Claude Code container, modes (Auto / Edits only …), persistent conversation, Changes tab release, takeover, read-only MCP for its own app, operator notes — [README] Features
- Tasks for apps (`/api/service/tasks`), NPS and in-app surveys, What's New per app — [README] Features; [ROUTES] `tasks.js`, `surveys.js`

**Crew agent hub**
- Crew page + 7 MCP tools; A2A 1.0 endpoint `POST /a2a` (JSON-RPC 2.0, SSE); people in the loop (`input_required`, standing rules); first-contact e-mail; held tasks; `<slug>-coder` on the roster; Crew map — [README] Features; [ROUTES] `a2a.js`, `crew.js`; memory index note "phases 1-3 shipped (v2.105.0-v2.107.0)"

**Monitoring / health**
- Health checks with auto-restart and e-mail; `appcrane_get_health` proxies app `/api/health` — [README] Features; [BL-MEM] item B shipped
- Per-app metrics: `GET /apps/:slug/metrics/:env` and a MetricsCard in AppManager (process info); admin app-cpu, app-metrics, leaderboards, active users, app storage; ServerCapacity page — `server/routes/monitoring.js` lines 30-389; `studio-web/src/pages/AppManager.tsx` line 290
- Job Health page (every background job ok/late/failing), server memory/disk alerts, host security-updates check, host limits, disk-full resilience — [README] Features
- Events timeline (audit + deploys + scans + browser errors + alerts); client error reporting; real-time presence — [README] Features
- SIEM/log streaming (syslog TCP+TLS RFC 5424, UDP, HTTPS webhook…) — [README] Features; [ROUTES] `siem.js`
- Anonymous daily install check-in (opt-out) — [README] Features

**Backups**
- Local nightly backup (7 copies) incl. managed DB dumps; off-site to S3/R2/MinIO with multipart, every managed git repo included; streamed per-repo archives; restore onto a bare host with no registry — [README] Features; [LG]
- Restore drills weekly into a scratch area (integrity, row counts, decryption) — [README] Features; [ROUTES] `restoreDrills.js`
- Config migrate between instances (CLI) — [README] "Migrate config between instances"

**Security scanning / compliance**
- Dependency (lockfile) and image scans on deploy/schedule/manual; immediate vulnerability e-mail; vuln digest; RCE auto-patch — [README] Features; [SVC] `appScan.js`, `imageScan.js`, `vulnDigest.js`, `autoPatch/`
- SBOM + build provenance — [README] §"Supply chain — SBOM + build provenance"
- Tamper-evident audit (SHA-256 hash chain, HMAC checkpoints); audit tags AGENT vs HUMAN (`actor_kind`) — [README] Features, "uncommon" #3
- Compliance evidence pack (SOC 2 CC6/CC7/CC8/A1/C1) — [README] Features; [ROUTES] `evidencePack.js`
- Node2Shell/Brotli request refusal; host hardening script — [README] Features

**Git hosting**
- Managed-app repos are bare repos under `DATA_DIR/repos` (v2.74.0 phases 1-3; boot-time migration off GitHub; uploads auto-converted to Crane-hosted, v2.76.0) — [README] Features; [LG]
- Clone/fetch over HTTPS at `/git/<slug>.git` (upload-pack only, HTTP Basic with API key, 404 for not-yours, throttle, audit); **push refused** with "AppCrane does not accept git push…" — [GITHTTP] lines 1-25
- GitHub App per instance (manifest flow) for connected repos; installation tokens; credentials never in URLs; attach explains uncovered repos (2.140.1) — [README] Features; working tree diff `server/services/githubCredential.js` `explainRepoNotCovered`

**UI**
- React SPA (`studio-web`) pages: Dashboard, Applications, AppManager, AppStudio, Adopt, Catalog, Crew, CrewMap, Events, Audit/AuditIntegrity/AuditLog, AccessReviews, IntakeQueue, JobHealth, Mcp, MyRequests, RequestDetail, ServerCapacity, Settings, Surveys, Tasks, Users, Docs, ClientErrors — `studio-web/src/pages/` listing
- App topbar `<crane-app-topbar>` with Request/picker, What's New dialog, auto-expanding side menu, timezone-correct times — [README] Features
- CLI `crane` (install, identity, key recovery, proxy/drift repair, config migration) — [README] §CLI Reference
- LLM gateway for hosted apps (Anthropic/OpenAI/OpenAI-compatible keys held by platform, usage) — [README] Features; [ROUTES] `llmGateway.js`
- Self-update from git origin (`/api/self-update`) — [CLAUDE] "Distribution & updating"

**Route files (server/routes/, names only)** — [ROUTES]
a2a, accessReviews, accessRules, adminMcpKeys, adopt, apiKeys, appGithubApp, appHandoff, appMcp, appPicker, appRoles, apps, appstudio, ask, auditChain, auth, autoPatch, backups, catalog, clientErrors, coder, config, crew, deploy, enhancements, envFiles, envVars, events, evidencePack, files, gitHttp, githubApp, githubAppWebhook, githubService, health, hostHardening, identity, intake, jobHealth, llmGateway, logs, managedDb, mcp, me, mfa, monitoring, notices, notifications, oauth, oauthAdmin, oauthConsent, oidc, plan, platformWhatsNew, presence, releaseCheck, restoreDrills, saml, scim, secretsProviderStatus, serviceApi, settings, siem, skills, ssoPopup, stagedFiles, surveys, tasks, tasksService, userAppKeys, userMcpKeys, users, viewAs, webhooks, whatsNew (75 files).

### Inferences
- Several items still listed in the 9-item global backlog are actually shipped per README: SQLite/off-site backup (#1, #5), deploy integrity (#6, v2.140.0), key TTL/expiry (#8, 90-day expiry), GitHub App auth (#9), ENCRYPTION_KEY move out of .env (#3 partially; README documents rotation). A writer should treat those as ALREADY SHIPPED, not backlog.
- "Auto-buildpack detection" (2026-06-28 #2) is effectively shipped (Nixpacks + generated Node/PHP Dockerfiles), though it requires the `nixpacks` binary on the host.
- "Per-app metrics dashboard" (2026-06-28 #3) is partially shipped: a per-app metrics endpoint and MetricsCard exist; whether it shows historical CPU/RAM/request graphs was not verified.
- "Managed databases" (2026-06-28 #1) is shipped in full multi-engine form (option 3), despite the 2026-08-02 downgrade note.
- "Exit the cloud importers" (#5) is partially shipped: Adopt (Lovable/Bolt/v0/Replit/Figma Make) and `vercel.json` crons import; no evidence of `Procfile`/`render.yaml`/Railway config import (0 hits in README/RN).

### Gaps
- GUIDE.md does not exist; usage docs live in README and `server/services/guides/`.
- Did not read all 121 release-note entries or the full 524-line CHANGELOG; inventory is driven by README Features, which is the most complete current list.
- Did not verify whether the per-app metrics UI is a time-series chart or a point-in-time process card.

## 2. What is already in the backlog or prior market-analysis picks?

### Takeaway
Open backlog is spread across four places: the 9-item global list, the long memory backlog (AI enhancement automation, hardening, GitHub service account, Memgraph, 2026-06-28 competitor roadmap, Storylane recording, CPU starvation, AlternativeTo, 2026-09-06 nine picks, local-git phase 4, Figma Make, multi-node fleet), and the in-repo BACKLOG.md (rejected decisions such as Caddy layer4). Some entries are stale (already shipped).

### Cited Findings

**Global backlog [BL-GLOBAL] (9 items)**
1. SQLite backup — no scheduled backup of the DB (stale: local + off-site backups shipped per [README])
2. Caddy config validation before apply — partially addressed in v2.1.2 (`caddy adapt`) per [BL-MEM]
3. ENCRYPTION_KEY rotation — no rotation mechanism (README now has a "Rotating ENCRYPTION_KEY" section and `keyRotation/` service; likely stale)
4. Check-for-updates gap 2 — upload apps have `commit_hash = "unknown"` (likely moot after uploads became Crane-hosted, [LG])
5. Backup/restore to S3/R2 with one-click restore (stale: shipped)
6. Deploy integrity / supply-chain verification, per-deploy diff preview (mostly shipped v2.140.0; diff preview in AppStudio queue not confirmed)
7. Audit-log anomaly detection — alert on first-time IP, unusual deploy hour, bulk env reads, rapid API calls (no evidence shipped)
8. Short-lived API keys + rotation + scoped keys (deploy-only, read-only) (expiry shipped; read-only MCP keys exist; deploy-only scope not confirmed)
9. GitHub App auth replacing PATs/service account (shipped, v2.75.0 onward)

**Memory backlog [BL-MEM]**
- AI enhancement automation (2026-04-14): new → selected → AI plan → user/admin revision loops → AI develops in Docker → PR. Largely realised through AppStudio + coder, but the two-loop approval flow as specced is not confirmed.
- Hardening (2026-04-12): SQLite backup, Caddy validation, ENCRYPTION_KEY rotation, port allocator persistence across reboots.
- Check-for-updates gap 1: return `reason: 'not_applicable'` when no GitHub URL.
- Deferred from v2.2.15: GitHub-hidden onboarding phase 2 (superseded by local git); login-screen unification — drop `dhk_admin_*` paste for humans.
- Memgraph integration (parked): graph of users/apps/audit, `appcrane_graph_query` Cypher tool, impact graph, first query "apps nobody touched in 90 days".
- Wire `scripts/check-role-patterns.sh --strict` into pre-commit + CI; optionally inject `managed-checks.yml` into managed app repos.
- Unify login screen (shape A: humans via identity session only).
- **Competitor-inspired roadmap (2026-06-28):** (1) managed databases [now shipped]; (2) auto-buildpack detection [effectively shipped]; (3) per-app metrics dashboard [partial]; (4) per-PR preview environments (ephemeral `preview-<pr>` stage, auto-destroy on merge); (5) "exit the cloud" migration importers (vercel.json/Procfile/render.yaml/Railway) [partial]; (6) Firecracker/gVisor/Kata microVM isolation tier. Lower priority: canary/progressive rollout (traffic split); service/template marketplace [catalogue exists]. Deliberately NOT pursued: autoscaling, multi-region edge, BYOC.
- **Storylane-style Record → Request (2026-07, planned):** rrweb recording in the app topbar, attach replay to a request, mask inputs by default, `request_recordings` table, later webm/GIF export, share links, console/network capture, guided tours. Nothing built.
- **CPU starvation (2026-08-03):** cap builds and agent containers, host CPU priority, aggregate CPU admission. Much now shipped per [README] (build caps, `--cpu-shares`, memory admission; [SVC] `cpuAdmission.js`).
- **AlternativeTo submission (2026-07-25, planned):** list as personal OSS project; positioning agent-native + enterprise-ready.
- **Market-analysis picks (2026-09-06), 9 items:**
  - B6 BYO-LLM configuration for AppCrane's own LLM paths (Anthropic, Bedrock, Azure) — 0 hits for Bedrock/Azure in README/RN; LLM gateway supports Anthropic/OpenAI/OpenAI-compatible for hosted apps only
  - C2 scratch sandbox primitive (no route/domain, TTL, exec channel)
  - C3 snapshot/restore of container + volume state as a named checkpoint (rollback is image-only)
  - C4 warm pool / prebuilt base images to cut cold deploy time
  - D1 owner as a required field + orphan report (owner backfill exists, [SVC] `ownerBackfill.js`; orphan report not confirmed)
  - D4 per-app README/docs surfaced in the UI
  - D5 scaffolder templates / golden-path skeletons (`adopt/scaffold.js` exists but is for adoption, not templates)
  - E1 `appcrane.yml` declarative config in app repo (today `deployhub.json` carries database, multitenant, access rules, node_version, etc.)
  - F4 published open-core boundary (Coder Community/Premium/AI Premium as reference). Note: `COMMERCIAL-LICENSE.md` exists in repo root (contents not read).
  - Explicitly NOT backlogged from that review: A1-A5 multi-host/fleet, B1-B5 agent governance, C1 per-PR previews, C5 app TTL, D2 scorecards, D3 dependency edges, E2-E5 config-as-code extras, F1 Daytona migration guide.
- `appcrane_delete_app`, `appcrane_get_audit`, Studio/coder on local repos — marked SHIPPED (v2.115.0 / verified 2026-10-21).
- 2026-09-13 local git phase 4: export a local managed repo back to GitHub (push all branches/tags, verify SHAs). Not built.
- 2026-09-13 leftovers: Ask Claude container still sees PAT in a mounted clone_url file; GitHub App does not cover AppStudio PRs, releases, snapshots, issues mirror.
- 2026-10-17 Figma Make integration: (1) docs for GitHub→AppCrane path, (2) AppCrane as Make custom MCP connector, (3) first-class "Deploy from Figma Make". Not started (though Adopt lists Figma Make as a source).
- 2026-10-21 multi-node / fleet: single host only; no remote enrolment, staged rings, maintenance windows. Not started.

**In-repo decision log [BL-REPO]**
- Caddy `layer4` plugin for non-HTTP / dual-plane apps — rejected twice (v2.42.0, v2.45.0) in favour of direct host port publish; reopen only if several apps need raw TCP with platform TLS or connection logging. (Further entries in the 119-line file not read in full.)

### Inferences
- For a "NEW / OVERLAPS BACKLOG / ALREADY SHIPPED" classification, the live open backlog is roughly: per-PR previews (note: explicitly declined 2026-09-06 as C1, so it is "declined" not just backlog), microVM isolation, canary rollout, migration importers beyond Vercel, BYO-LLM (Bedrock/Azure), scratch sandbox, snapshots, warm pool, orphan report, per-app docs, scaffolder templates, `appcrane.yml`, open-core boundary, record→request, audit anomaly detection, scoped keys, Memgraph/graph queries, login unification, local→GitHub export, Figma Make, multi-node fleet, git push (in flight).
- Items "decided NOT to do": autoscaling, multi-region edge, BYOC, multi-host fleet (2026-09-06, later re-added to backlog 2026-10-21 — a conflict worth flagging), agent governance B1-B5, scorecards, app TTL.

### Gaps
- The 2026-09-06 source analysis (30 ideas with all A-F refs) is not in these files; only the 9 picks and the not-backlogged ref list survive.
- Conflict: multi-host/fleet was excluded 2026-09-06 but added to backlog 2026-10-21 ([BL-MEM]); treat as backlogged (newer decision).

## 3. Planned in-flight work: git push to AppCrane, multitenancy, managed apps on local git

### Takeaway
Multitenancy (per-tenant SQLite) and managed-apps-on-local-git are both SHIPPED. Git push (receive-pack) to AppCrane is the one genuinely in-flight item: currently refused in code, with a specified build brief for accepting pushes in parallel with GitHub (dual push).

### Cited Findings
- **Git push (in flight, not built):** `server/routes/gitHttp.js` serves upload-pack only; push gets `PUSH_REFUSED`: "AppCrane does not accept git push. Release changes through the coder's Changes tab or the appcrane_push_to_managed_app MCP tool." — [GITHTTP] line 22
- Planned design: accept receive-pack for Crane-hosted repos, authenticated with the API key, per-app code-modify authz, 404 for not-yours; refuse force pushes, ref deletions and history rewrites; cap pack size; run no server-side hooks; audit every push; rate-limit failed auth; UI shows whether GitHub is ahead of or behind AppCrane's copy; document dual-push setup via `git remote set-url --add --push` — [SESSION] lines 91-103 (scheduled task "build git push to AppCrane, in parallel to GitHub")
- Motivation seen in-session: a ~15 MB binary had to bypass MCP via raw `git push` to the old GitHub AMC_ repo, then the supply-chain check (clone HEAD vs last AppCrane-pushed SHA) blocked deploys — [SESSION] line 1 excerpt
- Current uncommitted working tree is GitHub App/request-notify work (attach explains uncovered repo, recipient routing, platform-admin-as-owner tests), not receive-pack — `git diff --stat` (9 files, +199/-40)
- **Multitenancy (shipped):** cooperative per-tenant SQLite, tenant key = (org from email domain, user), path `/data/tenants/<domain>/u<userId>/db.sqlite`, purge on revoke; Phase 1 v2.22.0, Phase 2 v2.23.0 (`packages/tenant`, `appcrane-tenant`), Phase 3 v2.24.0 (storage + quota `tenant_quota_mb`); later per-file migrations (appcrane-tenant 1.1.0) and v2 identity signature (1.3.0) — [MT]; [README] Features and §4. Note the memory index line "not yet built" is stale; the memory file body says complete.
- **Managed apps on local git (shipped):** decided 2026-09-13; bare repos under `DATA_DIR/repos/<slug>.git`; phases 1-3 shipped in v2.74.0 (boot-time migration, per-app 300 s / total 1800 s budgets, off switch `APPCRANE_REPO_MIGRATION=off`); uploads converted to Crane-hosted in v2.76.0; repos included in backups; phase 4 (export back to GitHub) is backlog — [LG]; [README] Features
- Known weaknesses recorded: local SHA check is a weaker witness than GitHub (writer and verifier share a trust domain); not proven against real GitHub for LFS/large repos; crash between rename and DB update untested — [LG]

### Inferences
- Any proposed feature around "git push deploys", "dual remotes", or "GitHub mirror/sync status" OVERLAPS the in-flight receive-pack work and the backlogged phase-4 export.
- Any proposed "multi-tenant DB for apps" or "local git hosting / no GitHub required" is ALREADY SHIPPED.

### Gaps
- Could not confirm whether the receive-pack scheduled build has started or shipped after this snapshot; code on disk still refuses push.
- The exact UI design for the GitHub ahead/behind indicator is only one sentence in the brief.
