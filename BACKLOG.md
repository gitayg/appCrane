# AppCrane backlog

Work that was considered and deliberately **not** done, with the reasoning that
led there. The point of this file is that a future reader can weigh the tradeoff
again instead of rediscovering it — so each entry records what the option would
buy, what it would cost, and what tipped the decision. An entry leaves this file
when it ships (into `CHANGELOG.md`) or when it is decided against permanently
(rewrite it here as a "no", don't delete the reasoning).

Newest first.

---

## Plans and usage billing for the hosted service — planned, 2026-12-19

**Status:** planned (owner decision 2026-12-19), not built. For cloud.appcrane.dev.

**Plans.** Free: 3 apps per person, capped at 256 MB and 1/4 CPU per app,
2 GB storage, production asleep after 15 minutes without visitors, coding
agent with the person's own Claude licence, no backups.
Pro: our hardware cost + 20% + $1 per app per month, everything billed by use:
- no per-app memory or CPU cap, only a platform ceiling (about half the
  server's memory and CPU per app) so one runaway app cannot starve the others;
  each app guaranteed at least 256 MB and 1/4 CPU;
- CPU actually used (~$0.0082 per vCPU-hour);
- memory per hour while awake: the guaranteed amount, plus any use above it
  (~$0.002 per GB-hour);
- storage used, minimum 2 GB per app (~$0.048 per GB-month);
- backups on by default, the owner can turn them off per app; stored backup
  space billed (~$0.018 per GB-month);
- sleep time set by the owner (minimum 15 minutes, default 1 day);
- a monthly spending limit per owner (default $25), so a leak is not a surprise bill;
- prepaid credit top-ups keep card fees off small invoices.
Unlimited: our hardware cost + 15% + $2 per app per month, billed by use like
Pro, with a higher per-app ceiling (about the whole server minus the system
reserve, so it needs a bigger or second host) and a spending limit default of
$50.

**What it needs.**
1. Per-plan sleep timing: idle reclaim counts whole days (`inactive_days`,
   envSleeper.js `decide()`); production needs a minutes setting: fixed 15 min on free, owner-set on Pro (min 15 min, default 1 day); the
   plan is read once, and `visitClock()`, `inactivityForecast()` and
   memoryEviction.js must read the same number.
2. A plan per person (free/pro) that sets the app count, per-app memory/CPU
   caps (Pro: the platform ceiling only; the memory guarantee floor at 256 MB,
   memoryGuarantee.js clamps to 64 MB today), the sleep timing and whether
   backups run.
3. A monthly usage tally per person from what is already recorded:
   `metrics_history` (CPU, memory), the memory reservation
   (memoryGuarantee.js), disk peaks (`app_disk_peaks`), backup set sizes; and
   time awake from `env_sleep`; memory above the guarantee from the hourly
   average in `metrics_history`. A spending limit that, once reached, warns
   and then sleeps the owner's apps.
4. A payment provider and invoices; nothing exists today.

---

## A preview per pull request — deferred, 2026-12-19 (v2.183.0)

**Status:** deferred. Each app has one sandbox and one production; coder PR
branches preview into the sandbox (v2.150.0), one at a time.

**Who has it.** Render (including stacked PRs), Dokploy, Northflank and Vercel
start a throwaway environment for every open pull request and remove it on merge.

**What it would cost.** An environment today is exactly `sandbox` or
`production`: the `deployments.env` CHECK, container names
`appcrane-<slug>-<env>`, `apps/<slug>/<env>/` directories, disk images, Caddy
routes, managed-database scopes, idle reclaim, memory admission, approvals and
the governance views all assume the two. Per-PR environments need a third,
numbered kind of env everywhere, a database copy or empty seed per preview, a
memory budget (a busy repo can open ten PRs at once on one host) and a cleanup
job. Worth doing together with "More than one host", which brings a place to
put them.

---

## Point-in-time recovery for managed Postgres — deferred, 2026-12-19 (v2.183.0)

**Status:** deferred. Managed databases get nightly dumps and restore drills
(`managedDbBackup.js` reports `point_in_time_recovery: false`), so the worst-case
loss is up to a day of writes.

**Who has it.** Railway (Postgres, MySQL) and Fly.

**What it would cost.** WAL archiving per database server (`archive_command` to
the off-site bucket, e.g. with WAL-G), a base backup schedule, retention, and a
restore path that replays to a chosen time into a new database and then swaps
it in under the restore lock. The managed Postgres servers are shared per engine,
so recovery is per server, not per app database, unless each sensitive app gets
its own server. Restore drills would need to cover it too.

---

## More than one host — deferred, 2026-12-19 (v2.181.2)

**Status:** deferred, top of the product backlog. AppCrane deploys to the box it
runs on and nowhere else (README: "Multi-host / fleet deploys: no, single host").

**Why it came up.** The December 2026 competitive review: Coolify, Dokploy,
Komodo and Portainer place apps on several servers, and every hosted platform
scales out behind one dashboard. The site now sells AppCrane to IT for "the apps
people build with AI"; at that scale "only one server" is the first objection a
buyer raises, before governance or price.

**What it would buy.** One control plane (users, SSO, audit, approvals,
governance, evidence) over several Docker hosts: more apps than one machine holds,
a failed host that does not take every app down, and placement by data class
(restricted apps on their own host). It also answers the hosted-trial question:
a cloud.appcrane.dev pool could grow by adding workers instead of a bigger box.

**What it would cost.** Nearly everything assumes one host today: deploys run
`docker` locally, Caddy routes to loopback ports, managed databases share one
server per engine, disk images live under `/var/lib/appcrane/disks`, idle reclaim
and memory admission count one machine's RAM, backups copy one `DATA_DIR`, and
the attestation report measures one install. A worker agent needs its own
authentication, its own audit trail into the control plane's hash chain, image
distribution (a registry or `docker save` push), cross-host routing (Caddy on the
control plane reverse-proxying to workers over a private network or WireGuard) and
placement and failover rules. Each of the services above needs a per-host form.

**Hybrid: on-prem and AppCrane Cloud hosts under one control plane** (owner,
2026-12-19). Whatever design is chosen, a fleet must be able to mix hosts the
customer runs on its own premises with managed hosts on cloud.appcrane.dev, and
govern both together: one list of apps, one set of users, SSO and roles, one
audit chain, the same approvals and governance views. Placement then has a
location as well as a host: an app (or a data class, e.g. restricted) can be
pinned to on-prem, and a sandbox can run in the cloud while its production stays
on-prem. What that adds to the cost above:
- the link crosses the internet, not a private network: the worker dials out
  to the control plane (mutual TLS or WireGuard, no inbound port at the
  customer), and either side may be the control plane;
- a cloud host is metered and billed (the "Plans and usage billing" entry), an
  on-prem host is covered by the server's licence; the licence and the app
  limit need a rule for apps that move between the two;
- moving an app between locations moves its data: disk image, managed database
  dump and secrets, re-encrypted for the target, with the audit trail recording
  where each copy went;
- the attestation report and evidence pack must say which host and location
  each measurement came from, and never merge the two into one claim;
- the cloud side needs per-customer isolation (no shared database servers or
  networks across tenants), which the single shared cloud.appcrane.dev install
  does not have today.

**Options weighed, none chosen yet.**
- *Worker agent per host* (Komodo/Portainer pattern): smallest change to the
  model; the control plane keeps the database and the audit chain.
- *Docker Swarm*: free scheduling and overlay networking, but gVisor, egress
  confinement and per-container disk images do not carry over cleanly.
- *Kubernetes*: rejected for now; "no Kubernetes to run" is part of the pitch.
- *Several independent installs with a fleet view* (read-only overview across
  installs, the "fleet overview" idea from the same review): cheapest, answers
  "many servers, one view" but not placement or failover.

**Until then.** Say it plainly on the site ("Where the others win") and point a
buyer with more than one machine's worth of apps at several installs.

---

## Caddy `layer4` — reconsidered for dual-plane apps, rejected again, v2.45.0

**Status:** rejected for this case. v2.45.0 shipped `ingress_type: 'dual'` — a
second `docker run -p 0.0.0.0:<public_port>:<data_plane_port>` publish beside the
existing loopback one, Caddy untouched. This is the **second** time the `layer4`
plugin has been weighed and declined; the entry below records the first (v2.42.0).
Read both before opening it a third time.

**Why it came back.** v2.42.0's `tcp` ingress served an app that is entirely
non-HTTP. v2.45.0's case is different: an app with an HTTP **control plane** that
must stay behind Caddy *and* a raw **data plane** whose clients are already
configured for host port 8080. Because that app is partly HTTP, "let Caddy carry
both planes" looks plausible in a way it did not for a pure CONNECT proxy — so the
option was genuinely re-examined rather than waved off.

**Why it lost again, and the reasons are not the same ones as last time.**

- **Stock Caddy cannot pass raw TCP at all.** This is the decisive fact and it is
  not a preference: layer-4 proxying is not in the standard Caddy distribution.
  Using it means an `xcaddy` build with a pinned plugin version, shipped and
  maintained by us — a custom binary in place of the stock package, in front of
  **every app on the box**. A regression in that build takes down the whole
  platform; the direct publish's failure mode is confined to the one app whose
  port is published. That trade was disqualifying for one app in v2.42.0 and it is
  no worse now.
- **A direct publish is actually passthrough; `layer4` is a proxy.** For a data
  plane the requirement is that the client's bytes reach the container unaltered.
  Docker implements the publish as a DNAT rule (see the `DOCKER-USER`/`FORWARD`
  note in `onboarding.md`): the kernel rewrites the destination and the client's
  source address survives. A `layer4` route is a userspace proxy — it terminates
  one connection and opens another — which puts a hop in a path whose whole point
  is that there isn't one, and re-raises peer-address preservation
  (proxy-protocol, or the app losing the client IP) that the direct publish does
  not have to solve.
- **It buys nothing the dual model needs.** `layer4`'s advantages are platform TLS
  in front of a plain TCP upstream, connection logging, and SNI fan-out. A dual
  app already has all the platform TLS and logging that matters on its **control**
  plane, through ordinary Caddy. What the data plane needs is a specific host port
  and raw bytes, which is precisely what a publish gives.
- **Simpler, and it reuses what already exists.** `dual` needed one nullable
  column, one validator and one changed `-p` argument. The `public_port` allocator,
  the partial unique index, the reservation-across-flip behaviour and the
  `app-ingress-change` audit all came from v2.42.0 unchanged.

**What would change the answer** is unchanged from the entry below — several apps
needing raw TCP, a requirement that AppCrane terminate TLS for them, or a
compliance need for platform-side connection logs on non-HTTP traffic. Note that
one thing *did* move in `layer4`'s favour: `public_port` and now `data_plane_port`
are stored per-app values, so a `layer4` listener could adopt both as-is. The
blocker is the custom binary, not the data model.

---

## Caddy `layer4` for non-HTTP apps (Option A) — deferred, v2.42.0

**Status:** deferred. v2.42.0 shipped Option B instead — publishing the
container's port directly on the host (`0.0.0.0:<public_port>`), Caddy out of the
layer-4 path entirely. See `## TCP (layer-4) ingress` in
`server/services/guides/onboarding.md`.

**What it is.** [`mholt/caddy-l4`](https://github.com/mholt/caddy-l4) is a Caddy
plugin that adds TCP/UDP proxying to Caddy. With it, a raw-TCP app would be
another block in the Caddyfile AppCrane already generates — Caddy would listen on
the public port and proxy the connection to the container, instead of Docker
publishing the container's port on the host.

**What it would buy.**

- **One config surface.** Every app's ingress would stay in the generated
  Caddyfile. Today a TCP app's ingress lives in `docker run -p` args and an
  `apps.public_port` column, so "what is listening on this box" has two answers.
- **Platform TLS termination.** `layer4` can terminate TLS in front of a plain
  TCP upstream, so an app could get a Let's Encrypt certificate from AppCrane
  without implementing TLS itself. Under Option B a TCP app is plaintext unless
  it does its own TLS.
- **Connection logging.** Caddy would see and log every connection —
  open/close, bytes, peer address. Option B gives AppCrane *no* visibility into
  the traffic at all; the app is the only place a tunnel can be logged.
- Room to grow: SNI-based routing to several TCP apps behind one port, and
  proxy-protocol support, both of which Option B cannot express.

**What it would cost, and why that lost.**

- **A custom Caddy binary.** `layer4` is not in the standard distribution; using
  it means building Caddy with `xcaddy` and shipping that binary. AppCrane
  installs stock Caddy from Caddy's own apt repo today (`install.sh`:
  `apt-get install -y caddy`), so this adds a build step to installation, to
  `/api/self-update`, and to every upgrade path — plus the job of tracking
  upstream Caddy security releases ourselves instead of getting them from the
  package feed.
- **Blast radius.** That binary fronts **every** app on the box. A regression in
  a custom build takes down the whole platform, not one app. Option B's failure
  mode is confined to the one app whose port is published.
- **The trade.** One app needs raw TCP. Swapping the proxy that every app depends
  on, and taking on the maintenance of a custom build, is disproportionate to
  that. Option B needed a migration, an allocator, a docker-run flag and a
  protocol-aware health probe — and it left Caddy untouched.

**What would change the answer.** Several apps needing raw TCP; a requirement
that AppCrane terminate TLS for them; or a compliance need for
platform-side connection logs on non-HTTP traffic. If any of those arrive, the
work is: `xcaddy` build in CI with a pinned plugin version, a verified-checksum
install path, the generator emitting `layer4` blocks from `apps.public_port`, and
a rollback to stock Caddy that doesn't strand TCP apps. Note that Option A and
Option B are not mutually exclusive — `public_port` is already an allocated,
stored, per-app value, so a `layer4` listener could adopt it as-is.
