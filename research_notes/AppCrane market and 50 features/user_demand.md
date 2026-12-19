# Voice-of-Customer Demand Signals: Self-Hosted Deployment Platforms (2025-2026)

Method note: GitHub counts were pulled live on 2026-11-20 via the GitHub REST search API (`sort=reactions`) and GraphQL (`upvoteCount` on discussions). "+1" = thumbs-up reactions; "tot" = all reaction types. Coolify moved feature requests to GitHub Discussions (2,316 discussions), and the GraphQL API cannot sort discussions by votes, so only the 100 most recent Coolify discussions were ranked. Reddit could not be searched (reddit.com blocks this crawler); Reddit signal is a gap, partially substituted with Hacker News and blog posts.

AppCrane context (from README.md): single-host by design; 74 write-capable MCP tools; SAML/OIDC/SCIM/per-app roles/audit log (agent vs human) in the AGPL build; operator cannot read app secrets; per-tenant data isolation; managed repos; no multi-host, small template catalogue.

## Q1. Top-voted open feature requests on GitHub (Coolify, Dokploy, CapRover, Dokku, Kamal)

### Takeaway
Across repos, the highest-voted asks cluster into: (1) preview deployments (esp. for Compose), (2) horizontal scaling / multi-instance / multi-server migration, (3) backups to more destinations and backup UI, (4) declarative config / import-export / IaC (Pulumi, YAML apply), (5) external secret managers and secrets-at-rest encryption, (6) proxy choice and wildcard/Cloudflare TLS, (7) scale-to-zero and basic auth. Vote counts are modest (tens, not hundreds) except Dokploy's top items; Dokku and CapRover show almost no 2025-2026 vote activity.

### Cited Findings
**Dokploy (most active voting; open issues unless noted)**
- "caddy support" — 71 +1, 18 comments (2025-01) — [#1246](https://github.com/Dokploy/dokploy/issues/1246)
- Preview Deployments on Docker Compose apps — 53 +1 / 89 total reactions — [#2028](https://github.com/Dokploy/dokploy/issues/2028)
- Secret Manager integration (Vault, AWS Secrets Manager) — 60 +1 (closed) — [#3821](https://github.com/Dokploy/dokploy/issues/3821)
- Horizontal scaling: Compose replicas + autoscaling (HPA) — 56 +1 — [#2579](https://github.com/Dokploy/dokploy/issues/2579)
- Pulumi support — 45 +1 / 67 total — [#1555](https://github.com/Dokploy/dokploy/issues/1555)
- Pre/post deployment commands — 43 +1, 38 comments — [#110](https://github.com/Dokploy/dokploy/issues/110)
- Ability to pull updated Docker images via UI — 39 +1 (closed) — [#2655](https://github.com/Dokploy/dokploy/issues/2655)
- Declarative YAML config (`dokploy apply`) — 39 total reactions — [#4008](https://github.com/Dokploy/dokploy/issues/4008)
- Import/Export projects — 38 +1 — [#1733](https://github.com/Dokploy/dokploy/issues/1733)
- One-click migration of a service (volumes + config) to another server — 34 +1 (closed) — [#2260](https://github.com/Dokploy/dokploy/issues/2260)
- File browser for application folders — 33 total — [#1627](https://github.com/Dokploy/dokploy/issues/1627)
- Backup to more destination types — 30 +1, 58 comments — [#416](https://github.com/Dokploy/dokploy/issues/416)
- Preview deployments that also run DB migrations per preview — 29 +1 — [#2462](https://github.com/Dokploy/dokploy/issues/2462)
- Own wildcard domain/subdomain — 28 +1 — [#1404](https://github.com/Dokploy/dokploy/issues/1404)
- Container auto-sleep / scale to zero — 26 +1 — [#2154](https://github.com/Dokploy/dokploy/issues/2154)
- Network management and security concerns with Traefik — 24 +1 — [#2798](https://github.com/Dokploy/dokploy/issues/2798)
- Preview deployments from pre-built CI images — 24 +1 — [#2386](https://github.com/Dokploy/dokploy/issues/2386)
- Azure DevOps as a Git source — 22 +1 — [#1949](https://github.com/Dokploy/dokploy/issues/1949); GitLab MR previews — 22 +1 — [#1483](https://github.com/Dokploy/dokploy/issues/1483)
- Cloudflare Origin CA certificates — 21 +1 — [#1839](https://github.com/Dokploy/dokploy/issues/1839)
- Top recent discussion: "Security Roadmap: Hardening Self-Hosted Dokploy for Production" — 21 upvotes (2026-05). States env vars incl. DB passwords and API keys are stored plaintext in Dokploy's Postgres ("Anyone with DB access ... sees all secrets across all projects"), asks for AES-256-GCM at rest and external secret managers — [discussion #4360](https://github.com/Dokploy/dokploy/discussions/4360)
- "Why Dokploy Uses So Much Memory" — 4 upvotes — [discussion #4728](https://github.com/Dokploy/dokploy/discussions/4728); native k3s — 5 upvotes — [#4850](https://github.com/Dokploy/dokploy/discussions/4850)

**Coolify**
- "Coolify v5.x" announcement issue — 693 total reactions (66 +1, 301 hooray, 191 heart, 135 rocket), 176 comments. The founder writes the v4 codebase "has few tests" and "sometimes updates break existing functionality - which is a no-go"; v5 promises automated v4->v5 migration, new UI, and "simple production scalability" — [#5685](https://github.com/coollabsio/coolify/issues/5685)
- Backup Manager in the UI — 24 +1 — [#2389](https://github.com/coollabsio/coolify/issues/2389)
- Container info and network tab per container — 22 +1 — [#2495](https://github.com/coollabsio/coolify/issues/2495)
- Integrated backups for Git-based Docker Compose — 47 comments — [#7528](https://github.com/coollabsio/coolify/issues/7528); pgBackRest for Postgres backups — 24 total, 31 comments — [#7423](https://github.com/coollabsio/coolify/issues/7423)
- Do not share all env vars across all containers in a Compose project — 24 comments — [#7655](https://github.com/coollabsio/coolify/issues/7655)
- Most-reacted 2025+ items are update regressions, not features: "Traefik Proxy No Longer Working After Recent Update" — 68 +1, 51 comments — [#7193](https://github.com/coollabsio/coolify/issues/7193); update 453->454 failure — 24 +1 — [#7599](https://github.com/coollabsio/coolify/issues/7599); CPU spike doubled after update — 12 +1 — [#9198](https://github.com/coollabsio/coolify/issues/9198); "update now for PHP2Shell (CVE-2026-109618/109619)" — 26 total — [#12266](https://github.com/coollabsio/coolify/issues/12266)
- Recent Discussions (Oct-Nov 2026, low counts): integrated status page — 5 up — [#12450](https://github.com/coollabsio/coolify/discussions/12450); pull-based auto-deploy (poll Git) for servers that can't receive webhooks — 5 up — [#12250](https://github.com/coollabsio/coolify/discussions/12250); API exposing per-container CPU/memory — 3 up — [#12190](https://github.com/coollabsio/coolify/discussions/12190); application terminal access permission — 2 up — [#12570](https://github.com/coollabsio/coolify/discussions/12570)

**Kamal**
- Multiple instances of an app on a single server — 41 +1 / 64 total — [#1190](https://github.com/basecamp/kamal/issues/1190)
- Use `unregistry` to remove the Docker registry dependency — 34 +1 (closed) — [#1588](https://github.com/basecamp/kamal/issues/1588)
- Path-based proxy — 24 +1 (closed) — [#1458](https://github.com/basecamp/kamal/issues/1458)
- Basic auth — 23 +1 — [#1604](https://github.com/basecamp/kamal/issues/1604)
- Copying files for app — 17 +1 — [#1565](https://github.com/basecamp/kamal/issues/1565); wildcard 3rd-level domains — 16 +1 — [#1194](https://github.com/basecamp/kamal/issues/1194); load balancing across web hosts — 16 +1 PR — [#1490](https://github.com/basecamp/kamal/pull/1490)
- Secrets handling "Too Much Repetition, Error-Prone" — 9 +1 — [#1535](https://github.com/basecamp/kamal/issues/1535); "Rollback should be much more intuitive" — 5 +1 — [#1658](https://github.com/basecamp/kamal/issues/1658)
- Discussion "Who are the actual maintainers of this project?" — 13 upvotes (2025-09) — [#1654](https://github.com/basecamp/kamal/discussions/1654); "I am recommending against Kamal right now" — 8 upvotes (2026-04): cites net-ssh crypto, hard Docker dependency meaning "anyone able to deploy an app is implicitly granted anonymous root access to the production servers", `curl get.docker.com | sh` as root, thin docs — [#1823](https://github.com/basecamp/kamal/discussions/1823)

**CapRover** (mostly pre-2025 items; little new voting)
- Simplify deploying static files — 19 +1 (2020) — [#905](https://github.com/caprover/caprover/issues/905); DB migration best practices — 14 +1 — [#423](https://github.com/caprover/caprover/issues/423); HTTPS by default — 11 +1 — [#1623](https://github.com/caprover/caprover/issues/1623); appToken deploys able to fetch build logs — 8 +1 — [#1182](https://github.com/caprover/caprover/issues/1182); OpenAPI spec — 8 +1 — [#1990](https://github.com/caprover/caprover/issues/1990); replace Netdata with Beszel monitoring — 8 +1 (2026-07) — [#2410](https://github.com/caprover/caprover/issues/2410); view app logs from CLI — 6 +1 — [#2027](https://github.com/caprover/caprover/issues/2027)

**Dokku** (near-zero reactions; demand appears as issues/discussions)
- `releases` command for deployment history (a la `heroku releases`) — 2026-08 — [#8938](https://github.com/dokku/dokku/issues/8938); disk eaten by build cache — [discussion #6726](https://github.com/dokku/dokku/discussions/6726); image cache not cleaned — [#7604](https://github.com/dokku/dokku/issues/7604)

### Inferences
- Rank by aggregate votes across tools: preview deployments (~130 +1 across 4 Dokploy issues) > scaling/multi-instance/migration (~130 across Dokploy #2579/#2260 + Kamal #1190/#1490) > secrets management (Dokploy #3821 60 + #4360 21 + Kamal #1535) > backups (Dokploy #416 + Coolify #2389/#7528/#7423) > declarative/IaC/import-export (Dokploy #1555/#1733/#4008 ~140 total reactions) > proxy/TLS flexibility (Caddy 71, wildcard 28+16, Cloudflare origin 21+16+7) > scale-to-zero/basic auth.
- Several top asks are things AppCrane already ships (encrypted secrets with operator lockout, deploy history/rollback, audit, MCP write tools); the gaps vs demand are preview deployments, scale-to-zero, multi-instance/multi-server, declarative config export, external secret-manager integration, and backup destinations — worth checking against README before the report claims them.
- Coolify's most-reacted 2025-2026 items are regressions after updates, which is a stronger signal than any single feature request: upgrade safety is itself the top "feature."

### Gaps
- Coolify all-time top-voted Discussions could not be ranked (2,316 discussions, no vote sort in API); only the latest 100 were checked.
- Reaction counts favor older issues; normalizing by age was not done.

## Q2. Recurring complaints on Reddit / HN about Heroku/Vercel/Railway alternatives and self-hosting pain

### Takeaway
HN threads repeatedly cite: no zero-downtime deploys, weak/unclear backups for critical data, clunky UI and opaque failures, update regressions, multi-server/migration gaps, and the meta-complaint of "maintaining the PaaS instead of my app." Praise centers on cost and low day-to-day maintenance once working.

### Cited Findings
- HN "Coolify: Open-source and self-hostable Heroku/Netlify/Vercel alternative" (Apr 2025, 382 points, 180 comments): lack of zero-downtime deploys called a "deal breaker", pending requests "simply killed" on update; backups: "There just isn't a good way to use this with critical data"; UI "incredibly clunky", "no helpful UI feedback whatsoever" when proxy failed; scaling across servers "under planning", volumes not supported when cloning to another server; one user ended up "maintaining the PaaS instead of maintaining my app"; praise: Hack Club runs 100+ services on it, "weirdly reliable" — [HN 43555996](https://news.ycombinator.com/item?id=43555996)
- HN "Dokploy is the sweet spot between PaaS and EC2" (2025): one user says Coolify wouldn't run properly on a VPS where Dokploy worked first try; another switched from Dokploy to Coolify over ergonomics — [HN 44884077](https://news.ycombinator.com/item?id=44884077), [HN 44922603](https://news.ycombinator.com/item?id=44922603) (via search summary, not fully read)
- Coolify maintainer acknowledges v4 updates "sometimes ... break existing functionality" — [Coolify #5685](https://github.com/coollabsio/coolify/issues/5685)
- Backup breakage after upgrades: "Backup Now" broken after beta.421 (403 on /livewire/update) — [Coolify #6459](https://github.com/coollabsio/coolify/issues/6459); scheduled coolify-db backups never ran after v4.1.2 — [Coolify #10623](https://github.com/coollabsio/coolify/issues/10623)
- Coolify changelog lists multi-server fixes such as "stop reaching every server even when one is unreachable" and instance DB backups running on the wrong server — [Coolify changelog](https://coolify.io/changelog) (via search summary)
- Dokploy idle RAM ~0.8 GB vs Coolify ~1.2 GB (community-reported, secondary source) — [Cloudzy](https://cloudzy.com/blog/coolify-vs-dokploy/)
- Licensing distrust: an HN commenter calls Dokploy's "Broken license" not open source; several note most alternatives have a single maintainer — [HN 43555996](https://news.ycombinator.com/item?id=43555996)

### Inferences
- "Bus factor" and upgrade safety are recurring trust concerns (Coolify single-founder YOLO admission, Kamal "who are the maintainers" thread with 13 upvotes).

### Gaps
- Reddit (r/selfhosted, r/devops, r/webdev) could not be searched or fetched — the crawler is blocked. No Reddit upvote counts are in these notes. A follow-up via a logged-in browser is needed.
- G2/Capterra reviews were not checked (budget).

## Q3. Why people leave Vercel/Heroku/Railway/Render, and why they abandon self-hosted PaaS

### Takeaway
Leaving managed PaaS: usage-billing surprises (Vercel), platform stagnation (Heroku sustaining mode, Feb 2026), and control-plane outages (Railway, several in 2025-2026). Leaving self-hosted PaaS: upgrade breakage, backups that silently fail, abstraction friction with Compose, helper-image/resource overhead, and the operator burden — some users fall back to plain Docker Compose + webhook.

### Cited Findings
**Managed PaaS exits**
- Vercel moved Pro to a $20/month usage-credit model in Sept 2025; Vercel says over 100,000 paying teams see a decrease or no change — [Vercel blog](https://vercel.com/blog/new-pro-pricing-plan); forum users reported increases (e.g. "$20 a month bill to $160 in 9 days") — [Vercel community](https://community.vercel.com/t/updated-pro-plan/18608.md) (via search summary)
- Unwanted branch builds producing build-CPU charges ($651 thread) — [Vercel community](https://community.vercel.com/t/651-in-build-cpu-charges-after-repeatedly-trying-to-disable-automatic-builds/50240); bot traffic exhausting the Pro plan led one team to self-host — [dev.to](https://dev.to/kvetoslavnovak/why-we-left-vercel-and-switched-to-self-hosting-1k65) (both via search summary)
- Heroku announced a "sustaining engineering" model on Feb 6, 2026 (stability/security focus; coverage reports no new features and no new enterprise contracts for new customers) — [Simon Willison](https://simonwillison.net/2026/Feb/6/an-update-on-heroku/), [The Register](https://www.theregister.com/off-prem/2026/02/09/salesforce-puts-heroku-out-to-paasture/4102079), [Encore](https://encore.dev/resources/end-of-heroku)
- Railway published multiple 2025 incident reports: networking control plane failure (Apr 23) — [report](https://blog.railway.com/p/incident-report-april-23-2025); deploys/dashboard down (Oct 15) — [report](https://blog.railway.com/p/incident-report-oct-15th-2025); edge network failure across all regions (Oct 16) — [report](https://blog.railway.com/p/incident-report-oct-16th-2025); Postgres schema-change lock cascading failure (Oct 28) — [report](https://blog.railway.com/p/incident-report-oct-28th-2025); backend API down (Dec 8) — [report](https://blog.railway.com/p/incident-report-december-8-2025); a May 2026 control-plane outage tied to a GCP account suspension — [ilert postmortem library](https://www.ilert.com/postmortems/railway-gcp-account-suspension-control-plane-outage-may-2026) (title only, not read); July 2 2026 US-East outage — [report](https://blog.railway.com/p/incident-report-july-2-2026-us-east-services-outage)
- Render criticized for bandwidth cost ($30 per 100 GB) and lock-in; Railway egress $0.10/GB makes bills move with traffic (vendor comparison guides, treat as secondary) — [Cloud66](https://blog.cloud66.com/best-heroku-alternatives-in-2026-with-real-cost-comparisons), [DeployHQ](https://www.deployhq.com/blog/heroku-alternatives-render-railway-fly-deployhq-vps)

**Self-hosted PaaS abandonment**
- Cory Dransfeldt published "Migrating infrastructure off Coolify" (2026): moved to per-server docker-compose files plus a webhook container driving deploy scripts — [coryd.dev](https://www.coryd.dev/posts/2026/migrating-infrastructure-off-coolify) (403 on fetch; details from search summary only)
- agnos.is moved a site from Coolify to git push + webhook + Compose; describes the result as smaller and more isolated — [blog.agnos.is](https://blog.agnos.is/self-hosting-simplification) (search summary)
- A Coolify user found Compose-based config "annoying" because more had to live in the Compose file than the UI; a comparison notes Coolify injects a helper image per deployment — [LogRocket](https://blog.logrocket.com/dokploy-vs-coolify-production/) (search summary); helper-image job failures — 14 +1 — [Coolify #6298](https://github.com/coollabsio/coolify/issues/6298)
- Kamal critique: Docker = root for any deployer; installer pipes curl to sh as root — [Kamal #1823](https://github.com/basecamp/kamal/discussions/1823)

### Inferences
- The exit triggers from managed PaaS (cost surprise, stagnation, outages) and from self-hosted PaaS (upgrade risk, backup trust, ops burden) are mirror images: self-hosted wins on cost and control only if upgrades and backups are boringly safe.
- For AppCrane, "safe self-update with verified rollback" and "backups you can prove restore" map directly onto the top abandonment reasons.

### Gaps
- No quantitative survey of why users abandon self-hosted PaaS was found; evidence is anecdotal (blogs, HN, issue votes).
- Specific dollar figures from individual Vercel horror stories came from search summaries; primary pages were not all fetched.

## Q4. Pricing/business models for open-core self-hosted platforms

### Takeaway
Three models observed: (1) Coolify — everything free self-hosted, revenue from a cheap hosted control plane priced per server; (2) Dokploy — per-server cloud plus an Enterprise tier gating SSO/SCIM/audit/custom RBAC/white-label (the classic "SSO tax"); (3) Portainer — node-priced commercial license with all Business features in every paid plan and a 3-node free tier. Coolify's founder states they are profitable.

### Cited Findings
- Coolify: self-hosted free with all features; Cloud $5/month covers 2 servers, $3/month per extra server, 20% annual discount; Cloud runs the control plane, you bring servers; teams need an additional subscription on Cloud — [coolify.io/pricing](https://coolify.io/pricing). A third-party tracker lists a $19 Pro tier, conflicting with the official page — [toolradar](https://toolradar.com/tools/coolify/pricing)
- Coolify founder (2025): "We are profitable and growing." — [Coolify #5685](https://github.com/coollabsio/coolify/issues/5685)
- Dokploy: Hobby $4.50/server/month (1 user, limited backups: 1 per service/DB); Startup from $15/month with 3 servers, unlimited users, built-in Owner/Admin/Member roles, +$4.50/server; Enterprise (contact sales) adds custom RBAC, SSO (OIDC & SAML), SCIM, audit logs, white-labeling for self-hosted, MSA/SLA; 20% annual discount — [dokploy.com/pricing](https://dokploy.com/pricing)
- Portainer: "Priced by the node, not the seat"; Starter $1,045/yr (5-15 nodes, up to 16 vCPU/node, community support); Scale $2,095/yr (5-25 nodes, 9x5 NBD support); Enterprise custom; "Every plan includes all Business Edition features from day one"; free 3 nodes; 45-day 15-node trial — [portainer.io/pricing](https://www.portainer.io/pricing)

### Inferences
- Per-server/per-node pricing is the norm; per-seat pricing is absent among these tools, and per-team pricing appears only in Coolify Cloud.
- Dokploy demonstrates willingness to gate governance (SSO/SCIM/audit) as the enterprise upsell; AppCrane giving these away in AGPL forecloses that lever, so monetization would need to come from hosted control plane, support/SLA, or compliance artifacts (Portainer sells security assessment reports and TAA certificates at Enterprise).

### Gaps
- No revenue figures for Dokploy or Portainer; Coolify profitability is a self-statement.
- Conversion rates from free self-hosted to paid were not found.
