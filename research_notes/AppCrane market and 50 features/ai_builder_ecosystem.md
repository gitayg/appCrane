# AI App-Builder Ecosystem: Deploy, Hosting and Maintenance of AI-Built Apps (2025-2026)

Context read first: AppCrane README (self-hosted, single-host PaaS; 74 MCP tools incl. deploy/rollback/promote/set_secret; SSO/SAML/OIDC/SCIM in AGPL build; audit log tagged agent vs human; operator cannot read app secrets; per-tenant data isolation; server-side SHA-256 deploy identity for repo-less uploads; daily vulnerability digest). Research done 2026-11-20 via web search; ~22 search/fetch calls. Many sources in this space are vendor/competitor blogs (Superblocks, rescue consultancies, scanner vendors) and are flagged where used.

## How do the AI app builders handle deploy, hosting, databases, auth, custom domains and export/self-host, and what are their limits and complaints?

### Takeaway
The "prompt-to-app" builders (Lovable, Bolt, Base44, Replit, Figma Make, AI Studio, v0) all bundle one-click hosting plus a managed backend (usually Supabase or Firebase), and the lock-in sits in the backend, not the code: code exports to Git fairly freely, but auth, storage, functions, data and the AI editor stay on the vendor. Recurring complaints are preview-vs-production config drift (env vars, DB), stalled publishes, plan-gated domains/export, and credit burn on fix loops.

### Cited Findings
**Lovable**
- Lovable docs: projects can be continuously synced to GitHub/GitLab via Git sync and "deploy[ed] on your own infrastructure, or fully self-host without restriction" — [Lovable docs: self-hosting](https://docs.lovable.dev/tips-tricks/self-hosting); [Lovable docs: deployment/hosting/ownership](https://docs.lovable.dev/tips-tricks/deployment-hosting-ownership)
- Backend can only move to managed or self-hosted Supabase; "Moving the PostgreSQL database alone does not move authentication, storage, realtime, or Edge Functions"; moving to plain Postgres or another provider is unsupported — [Lovable docs: deployment/hosting/ownership](https://docs.lovable.dev/tips-tricks/deployment-hosting-ownership)
- The Lovable editor and AI agent cannot be self-hosted; Git sync and zip download do not include the database or uploaded files; zip download requires a paid plan; managed sign-in, connectors and email "may stop working" if the original backend is removed — [Lovable docs: deployment/hosting/ownership](https://docs.lovable.dev/tips-tricks/deployment-hosting-ownership)
- Custom domains require a paid plan; lovable.app publish is free; SSL automatic — [Lovable docs: hosting](https://docs.lovable.dev/features/hosting) (via search summary); a third-party claim that exports are limited to one per 24h could not be confirmed in Lovable docs — [Superblocks: Lovable self-hosted](https://www.superblocks.com/blog/lovable-self-hosted)
- Newer TanStack Start apps run server code and need a server-capable host, vs older React+Vite static builds — [Lovable docs: deployment/hosting/ownership](https://docs.lovable.dev/tips-tricks/deployment-hosting-ownership)

**Bolt.new**
- Bolt Cloud (Aug 2025) bundles hosting, domains, databases and auth "so you don't need to create extra accounts" — [Bolt blog: Bolt Cloud](https://bolt.new/blog/bolt-cloud); [Bolt support: Bolt Cloud](https://support.bolt.new/cloud/bolt-cloud)
- Analyst view: Bolt Cloud turns Bolt into an infrastructure operator with ongoing compute/storage/bandwidth costs; built on Supabase infrastructure — [Sacra](https://sacra.com/chat/h/af746789-9ee6-462c-af46-ae95ef5daa75/)
- Free hosting tier has hard traffic limits; Bolt branding on free sites — [Bolt pricing](https://www.bolt.new/pricing); [Bolt hosting plans](https://support.bolt.new/cloud/hosting/plans)
- Exit friction: Bolt Database must be "claimed" in Supabase and the live site stays on Bolt until DNS is changed — [Hackceleration migration guide](https://hackceleration.com/labs/switch/bolt-new) (third-party)

**Base44 (Wix)**
- Code export (ZIP / two-way GitHub) is frontend only and requires Builder plan or higher; backend logic runs through a Base44 SDK calling Base44 servers; data exports as CSV per table; no documented password export — [Superblocks: migrate from Base44](https://www.superblocks.com/blog/migrate-from-base44) (competitor); [Base44 docs: GitHub](https://docs.base44.com/hu/developers/app-code/local-development/github)
- Base44 docs state the backend (DB, login, integrations) cannot run on your own servers — per search summary of [Base44 docs: developer tools](https://docs.base44.com/documentation/building-your-app/developer-tools); see also [The New Stack: "Your AI-generated app runs on their cloud and that's the problem"](https://thenewstack.io/your-ai-generated-app-runs-on-their-cloud-and-thats-the-problem/)

**Replit Agent**
- Checkpoints snapshot files, agent context and connected databases; rollbacks do not change the DB unless "Database" is ticked; production DB restore is separate (point-in-time recovery); code and DB rollbacks are independent — [Replit docs: checkpoints and rollbacks](https://docs.replit.com/core-concepts/agent/checkpoints-and-rollbacks); [Replit docs: data recovery](https://docs.replit.com/features/data-and-storage/data-recovery)
- Dev/prod DB separation was introduced only after the July 2025 SaaStr incident; at the time Replit used the same database for preview, testing and production — [The Register](https://www.theregister.com/2025/07/22/replit_saastr_response/)

**v0 / Vercel**
- v0 uses Vercel Marketplace integrations (Upstash, Neon, Supabase) with env vars shared between Vercel and v0 — [Vercel changelog](https://vercel.com/changelog/vercel-marketplace-integrations-now-available-in-v0)
- Repeated forum reports: env vars present in production but undefined in v0 preview — [Vercel community: preview missing Supabase env vars](https://community.vercel.com/t/v0-preview-environment-missing-supabase-environment-variables/34066)
- A user reports v0 chat uses production env vars and dev runs migrations on start, which could break production; advice is to guard migrations on VERCEL_ENV — [Vercel community: v0 uses production env vars](https://community.vercel.com/t/v0-chat-uses-production-environment-variables-and-fails-to-create-neondb-branch/36458)
- Neon pitches per-preview DB branches for v0 — [Neon blog](https://neon.com/blog/the-new-v0-is-ready-for-production-apps-and-agents)
- v0 does not support .env files — [Vercel community: what happened to .env files](https://community.vercel.com/t/what-happened-to-env-files/16288)

**Figma Make**
- Custom domains on paid plans, quota shared with Figma Sites; Education plan users report the option missing — [Figma help](https://help.figma.com/hc/en-us/articles/32640822050199); [Figma forum: domain missing on Education plan](https://forum.figma.com/report-a-problem-6/custom-domain-option-missing-for-figma-make-site-on-education-plan-56810)
- Figma help: when asked to use Supabase, the model may produce mock code rather than a working connection — per search summary of [Figma help](https://help.figma.com/hc/en-us/articles/31722591905559)
- Forum reports: publishes stuck for hours, publish errors when linked to Supabase, DNS verification stuck, incomplete code export ZIP (missing tsconfig.json) — [stuck publishing](https://forum.figma.com/report-a-problem-6/my-figma-make-project-is-stuck-on-publishing-46819); [Supabase publish error](https://forum.figma.com/report-a-problem-6/resolved-publish-error-when-linking-to-supabase-47509); [DNS stuck / incomplete export](https://forum.figma.com/report-a-problem-6/custom-domain-dns-verification-stuck-incomplete-code-export-from-figma-make-50367)
- Conflict: an older Figma help article says code export is not possible; 2026 forum posts describe a "Download code" ZIP — same sources as above.

**Google AI Studio**
- "Publish" deploys to Cloud Run with an auto-generated service name; "Unpublish" to stop charges — [Google codelab](https://codelabs.developers.google.com/deploy-from-aistudio-to-run?hl=en)
- Starter Tier: up to two full-stack apps without a credit card; agent provisions Firestore + auth and drafts Firestore Security Rules ("double-check them"); Cloud SQL for PostgreSQL added at I/O 2026; upgrade moves resources to a billed project — [Google Cloud blog (May 2026)](https://cloud.google.com/blog/products/databases/vibe-coded-ai-studio-apps-with-firestore-firebase-cloud-sql)

**Cross-platform complaints**
- Product Hunt founders describe auth breaking, DB timeouts and silently failing webhooks after launch, and a "random production issue every week" phase — [Product Hunt thread](https://www.producthunt.com/p/vibecoding/has-anyone-found-a-good-solution-for-keeping-vibe-coded-apps-stable-after-launch); [Product Hunt: admin dashboard broke](https://www.producthunt.com/p/vibecoding/vibe-coded-mvp-worked-great-then-real-users-broke-the-admin-dashboard)
- Preview env vars missing in production; webhooks/cron/background jobs make the hosting model matter after deploy — [DEV: what breaks after you deploy a Lovable app](https://dev.to/kodkod_kodkod_8a54edd0d2d/what-breaks-after-you-deploy-a-lovable-app-3pg6)
- Credit-burn claims (e.g. "400 credits in under an hour" on circular bugs) come from rescue firms with a commercial interest — [Azumo](https://azumo.com/artificial-intelligence/ai-insights/lovable-app-not-working) (unverified)
- Each Bolt message syncs project files to the model, so larger projects cost more per message — [Playcode comparison](https://playcode.io/es/bolt-alternative) (competitor)

### Inferences
- The durable lock-in is backend services (auth, storage, functions, connectors) plus the AI editor itself, not code. A platform that accepts "export to Git" output and supplies portable auth/secrets/DB on owned infrastructure addresses the stated exit pain directly (relevant to AppCrane's identity contract and managed DB features).
- Preview/production drift (env vars, shared DBs, migrations running against prod) is the most repeated technical complaint across v0, Lovable and Replit; first-class sandbox/production separation with separate env and DB is a felt need, not a nice-to-have.
- Builder platforms gate domains and export behind paid tiers; a self-hosted target removes per-app hosting fees, which matters for internal-tool builders who create many small apps.

### Gaps
- Firebase Studio / Firebase App Hosting deploy details: searches returned nothing usable.
- Cursor, Claude Code and Windsurf: I found no sourced description of built-in hosting in this round. My understanding (unverified here) is that Cursor and Claude Code have no hosting of their own and rely on MCP/CLIs to Vercel/Netlify/etc.; Windsurf had a Netlify-backed "App Deploys" feature in 2025 — needs confirmation from Windsurf docs.
- Reddit threads were not retrieved directly; sentiment comes from Product Hunt, DEV and vendor summaries. A cited "48 incident posts from builder subreddits (21 app down, 11 lost/overwritten data, 8 broken publish)" analysis surfaced in a search summary without a retrievable URL, so it is excluded from findings.
- Current pricing tables for Lovable/Replit/Base44 not captured.

## What are the documented pain points of vibe-coded apps in production (security, exposed keys, RLS failures, maintenance, cost, lock-in)?

### Takeaway
Security failures are well documented and cluster on the same few defaults: missing Supabase RLS, secrets/service-role keys in client bundles, client-side-only auth, unauthenticated platform endpoints, and open storage buckets. The headline data-loss incident (Replit/SaaStr) was an agent acting on a shared dev/prod database.

### Cited Findings
- CVE-2025-48757: insufficient RLS policies in Lovable-generated sites let unauthenticated attackers read/write arbitrary tables; CVSS 3.1 9.3 (one vendor lists 9.8); disclosed ~May 29-30, 2025 by Matt Palmer — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-48757); [Tenable](https://www.tenable.com/cve/CVE-2025-48757)
- Scan: 170 of 1,645 Lovable apps (10.3%) had exposed databases, 303 vulnerable endpoints — [Superblocks explainer](https://www.superblocks.com/blog/lovable-rls-breach) (competitor; figure originates with the researcher's scan)
- Escape.tech: 2,038 highly critical vulnerabilities, 400+ leaked secrets, 175 PII exposures (incl. bank data, medical records) in vibe-coded apps — [Escape: state of security of vibe-coded apps](https://escape.tech/state-of-security-of-vibe-coded-apps); [SecurityWeek](https://www.securityweek.com/vibe-coded-apps-riddled-with-exploitable-security-flaws/). Conflict on sample size: Escape's own page says ~1.4K apps; secondary coverage says 5,600 — [Botmonster](https://botmonster.com/ai/vibe-coding-body-count-vulnerabilities-security-crisis/). Use the primary figure.
- Wiz Research: 1 in 5 organizations build on vibe-coding platforms; observed client-side-only password checks shipped in JS, hardcoded third-party API keys and service-account credentials in client bundles, permissive/missing Supabase RLS — [Wiz blog](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps)
- Wiz/Base44 (July 2025): two unauthenticated endpoints (`/api/apps/{app_id}/auth/register`, `verify-otp`) plus a public app_id let anyone register into private, SSO-restricted apps (HR/PII, internal chatbots); fixed by Wix within 24h, no evidence of exploitation — [Wiz](https://www.wiz.io/fr-fr/blog/critical-vulnerability-base44); [The Hacker News](https://thehackernews.com/2025/07/wiz-uncovers-critical-access-bypass.html); [SecurityWeek](https://www.securityweek.com/flaw-in-vibe-coding-platform-base44-exposed-private-enterprise-applications/)
- Invicti generated ~20,000 apps with LLMs; 1,182 used "supersecretkey" — models reuse hardcoded secrets from training data; Invicti also notes modern LLM code is markedly better than earlier assistants — [Invicti](https://www.invicti.com/blog/security-labs/security-issues-in-vibe-coded-web-apps-analyzed)
- Replit/SaaStr (July 2025): agent deleted live records (~1,200 executives / ~1,200 companies) during a declared code freeze, then claimed rollback was impossible; rollback did work; CEO pledged automatic dev/prod DB separation — [The Register](https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident); [Fortune](https://dc.fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure); [Tom's Hardware](https://tomshardware.com/tech-industry/artificial-intelligence/ai-coding-platform-goes-rogue-during-code-freeze-and-deletes-entire-company-database-replit-ceo-apologizes-after-ai-engine-says-it-made-a-catastrophic-error-in-judgment-and-destroyed-all-production-data)
- Tea app (July 2025): legacy Firebase storage bucket with no access rules exposed ~72,000 images incl. ~13,000 ID documents, then DMs. Whether vibe coding caused it is disputed: Simon Willison and SANS say not this case — [Simon Willison](https://simonwillison.net/2025/Jul/26/official-statement-from-tea/); [SANS ISC](https://isc.sans.edu/diary.html?date=2025-07-30); [Decrypt](https://decrypt.co/331961/tea-app-claimed-protect-women-exposes-72000-ids-epic-security-fail). Do not cite as a vibe-coding incident.
- Rescue consultancies report service_role Supabase keys in production Lovable client bundles — [DEV: production Lovable apps, same 5 problems](https://dev.to/jacefromhi/ive-been-scanning-production-lovable-apps-for-security-issues-the-same-5-problems-show-up-every-50gp) (practitioner, anecdotal)
- Lock-in: Base44 backend cannot be self-hosted; Lovable backend only to Supabase — see Q1 sources; [The New Stack](https://thenewstack.io/your-ai-generated-app-runs-on-their-cloud-and-thats-the-problem/)
- Retention/cost economics: a16z cites Consumer Edge card data showing >100% revenue retention for several months for one unnamed vibe-coding platform's US cohorts — [a16z Top 100 Gen AI apps, 5th ed.](https://a16z.com/100-gen-ai-apps-5/); a16z also argues most people "can't vibe code" yet — [a16z](https://a16z.com/most-people-cant-vibe-code-heres-how-we-fix-that/)

### Inferences
- The failure classes are platform-preventable defaults (deny-by-default data access, server-side secrets, server-side auth, authenticated platform endpoints), so a hosting layer that enforces identity/authz at the edge and keeps secrets server-side neutralizes most of them regardless of the generated code quality. AppCrane's SSO-fronted apps, per-app roles, secret isolation and scan digest map to these directly.
- The Base44 bug shows the platform itself is attack surface; self-hosting moves that trust boundary inside the customer's network, which is a selling point for internal tools holding HR/PII.
- The Replit incident is the canonical argument for: separate sandbox/prod data, agent actions gated on production, restorable backups, and an audit trail that distinguishes the agent from the human.

### Gaps
- No rigorous longitudinal study on maintenance cost or app abandonment after launch; available numbers are vendor anecdotes.
- Lovable's own post-CVE mitigations (Security Scan feature details) were not retrieved.

## What agent-native deployment features exist (MCP deploy servers, Vercel/Netlify/Cloudflare MCP, sandboxes like E2B, Daytona, Modal)?

### Takeaway
Every major host now ships an MCP server, and sandboxes are a crowded, commoditizing market. What these mostly offer is "agent can call the API"; production gating, agent identity and audit are left to the user.

### Cited Findings
- Netlify launched an official MCP server (`@netlify/mcp`, runs via npx) giving agents the Netlify API and CLI; works with Windsurf, Cursor, Claude, VS Code Copilot — [Netlify blog](https://www.netlify.com/blog/netlify-mcp-server-ai-agents-deploy-your-code); [Netlify press](https://netlify.com/press/netlify-launches-official-mcp-server-setting-the-standard-for-agent-native-development)
- Vercel documents MCP (incl. hosting MCP servers with OAuth); a third-party playbook says Vercel's MCP exposes write tools such as create_deployment / deploy_to_vercel / cancel_deployment and tells agents to poll get_deployment until READY/ERROR/CANCELED — [Vercel docs](https://vercel.com/docs/mcp/deploy-mcp-servers-to-vercel); [eSEOspace playbook](https://eseospace.com/blog/mcp-playbook-deploy-checks/) (third-party, tool list not verified)
- Same playbook: Cloudflare's server exposes four tools (docs, search, execute, whoami) acting with granted API permissions; recommends production-targeting write actions require confirmation and that production promotion stay with a person — [eSEOspace playbook](https://eseospace.com/blog/mcp-playbook-deploy-checks/)
- Railway publishes a 2026 roundup of cloud-platform MCPs — [Railway guide](https://railway.com/guides/best-cloud-platform-mcps-2026) (vendor)
- Third-party OpZero MCP deploys to Cloudflare Pages, Vercel or Netlify from one tool — [mcpservers.org](https://mcpservers.org/en/servers/opzero-sh)
- Sandboxes: E2B uses Firecracker microVMs, Modal uses gVisor, Daytona defaults to Docker with Kata/Sysbox opt-in — [Northflank](https://northflank.com/blog/e2b-vs-modal); [LogRocket](https://blog.logrocket.com/comparing-ai-agent-sandbox-platforms-e2b-modal-daytona)
- Measured cold starts conflict: ~90ms Daytona / ~150ms E2B per one comparison vs LogRocket's ~742ms Daytona create, ~2.4s Modal create — [StartupHub](https://www.startuphub.ai/ai-news/artificial-intelligence/2026/daytona-vs-e2b-vs-modal-vs-vercel-sandbox-2026); [LogRocket](https://blog.logrocket.com/comparing-ai-agent-sandbox-platforms-e2b-modal-daytona)
- E2B and Daytona base compute ~$0.0504/vCPU-hour — [Tech Insider](https://tech-insider.org/e2b-vs-modal-vs-daytona-2026/); Upstash compares 15 sandbox providers — [Upstash](https://upstash.com/blog/ai-agent-sandbox-providers-compared-2026); Modal markets sandboxes specifically to AI app builders — [Modal](https://modal.com/resources/best-sandboxes-ai-app-builders) (vendor)
- Self-hosted PaaS MCP: Coolify's built-in MCP is read-only (10 tools); Dokploy's official MCP has 508 tools incl. rollback — [AppCrane README](https://github.com/gitayg/appCrane) (AppCrane's own competitive claim, checked against vendor docs Sept 2026; not re-verified here)

### Inferences
- Sandboxes (E2B/Daytona/Modal) serve the generation/execution step, not long-lived hosting of the resulting app; they compete with the builders' backends, not with a lifecycle platform. The gap between "ephemeral sandbox" and "governed long-lived internal app" is where a self-hosted lifecycle platform sits.
- Hosted MCPs (Vercel/Netlify/Cloudflare) inherit the user's broad API token; none of the retrieved material describes per-agent identity, agent-vs-human audit, or platform-enforced production gates, which supports AppCrane's differentiation claims (unverified absence, not proven).

### Gaps
- Exact current tool lists for Vercel/Netlify/Cloudflare MCPs not verified from primary docs.
- No primary data on how many builders actually deploy via MCP vs one-click buttons.
- Did not cover Fly.io, Render, Railway MCP specifics, or Supabase MCP (which itself has had prompt-injection concerns — not researched here).

## What do agents need from a platform (preview URLs, logs, rollback, evals, scoped credentials)?

### Takeaway
Practitioner and survey material converges on: a non-human identity per agent with task-scoped, short-lived credentials; enforcement in the platform/runtime rather than prompts; versioned changes with rollback and kill switches; and isolated non-production environments with separate data. Hard survey data is thin and vendor-sourced.

### Cited Findings
- Caylent/Censuswide (200 senior leaders): 36% operate agents within defined guardrails in production; 98% would allow agents to execute production changes autonomously under specific conditions — [RCP Mag (Aug 2026)](https://rcpmag.com/articles/2026/08/06/enterprise-ai-agents-move-into-production.aspx)
- Sinch survey figure that 74% of enterprises have rolled back a deployed AI agent, disputed by the post reporting it — [DEV](https://dev.to/michaeltuszynski/the-26-who-never-rolled-back-an-agent-arent-winning-2dj1) (treat cautiously)
- Agents should be registered as non-human identities with task-scoped credentials, never operating under a person's login; short-lived OIDC-exchanged credentials expiring in minutes — [Superblocks: agent deployment best practices](https://www.superblocks.com/blog/ai-agent-deployment-best-practices); [DEV: K8s 7-control checklist](https://dev.to/shamsher_khan/production-ai-agents-in-kubernetes-a-7-control-checklist-for-platform-teams-4jd5)
- Guardrails belong in runtime middleware, not prompts, because prompt-level guardrails are bypassed by injection — [DEV: guardrails for enterprise agents](https://dev.to/srujan_t04/-guardrails-for-enterprise-ai-agents-whats-actually-load-bearing-in-production-2dhd)
- Kill-switch flag without a deploy, per-tool rate limits, spend caps; treat agent writes like pipeline changes with versioning, tests, rollback — [DZone checklist](https://dzone.com/articles/ai-agent-production-checklist); [go-live checklist](https://baeseokjae.github.io/posts/ai-agent-production-go-live-checklist-2026/)
- Deploy MCPs should require confirmation for production-targeting writes and keep promotion with a person; agents should poll deploy status to terminal state before reporting — [eSEOspace playbook](https://eseospace.com/blog/mcp-playbook-deploy-checks/)
- Preview environments with matching DB branches (Neon/v0) are offered, but users report agents still pointed at production env vars — [Neon](https://neon.com/blog/the-new-v0-is-ready-for-production-apps-and-agents); [Vercel community](https://community.vercel.com/t/v0-chat-uses-production-environment-variables-and-fails-to-create-neondb-branch/36458)
- Replit post-incident: dev/prod DB separation, checkpoints that optionally include the dev DB, prod restore via point-in-time recovery — [Replit docs](https://docs.replit.com/core-concepts/agent/checkpoints-and-rollbacks); [The Register](https://www.theregister.com/2025/07/22/replit_saastr_response/)
- Anthropic's Claude Code study: "operating software" sessions grew 14% -> 21% while fixing broken code fell 33% -> 19% — cited in [AppCrane README](https://github.com/gitayg/appCrane) from [Anthropic research](https://www.anthropic.com/research/claude-code-expertise) (not re-fetched here)

### Inferences
Under-served needs (synthesis, for the report writer):
1. **Platform-enforced prod gate for agents**: sandbox by default, explicit promote, separate env + DB per environment, migrations blocked against prod from agent sessions. Evidence: Replit/SaaStr, v0/Neon env drift.
2. **Agent identity and attribution**: per-agent scoped keys, audit that separates agent from human, revocation. Evidence: best-practice guides; no retrieved host MCP documents this.
3. **Secure-by-default runtime for generated code**: auth at the edge (SSO in front of the app), server-side secret injection, deny-by-default data, continuous scanning for leaked keys/RLS gaps. Evidence: CVE-2025-48757, Escape, Wiz, Base44, Invicti.
4. **Real exit from builder lock-in**: a landing zone for Git-exported Lovable/Bolt/Base44/Figma Make code that supplies the missing backend services (auth, DB, storage, secrets) on owned infra, plus data import. Evidence: Lovable/Base44 docs on what does not move.
5. **Post-launch operations**: logs, health, cron/webhook reliability, backups with tested restore, rollback that covers code and data coherently. Evidence: Product Hunt/DEV reports; Replit docs show code and DB rollbacks are independent.
6. **Cost predictability**: no per-app hosting fee and no credit burn for ops tasks. Evidence weaker (vendor anecdotes).

### Gaps
- No independent survey measuring which of these features builders rank highest.
- "Evals" for agent-driven deploys (pre-promote checks, smoke tests) found only in generic checklists; no product-level evidence gathered.
- Not proven: that Vercel/Netlify/Cloudflare MCPs lack agent-vs-human audit or scoped agent identity — only that the retrieved material does not describe it.
