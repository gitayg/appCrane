# WorkOS components for AppCrane

Researched 2026-11-21. Sources: workos.com product pages and docs (fetched as Markdown via `https://workos.com/<path>.md`),
`https://workos.com/changelog/llms.txt`, the GitHub API for `github.com/workos` (124 repos) and the npm registry.
AppCrane baseline: `README.md` in this repo (Features, Identity contract and Permission Model sections), plus a grep of
`server/` where the README did not settle a question.

## 0. The headline: WorkOS now ships an AppCrane competitor

On 2026-11-16 WorkOS announced **Atlas**, in early access: "Deploy AI-built internal apps with company sign-in, admin-approved data
connections, and centrally managed access" (https://workos.com/changelog/atlas-build-and-share-internal-apps-with-ai).
The product page (https://workos.com/atlas) says "Vibe-code anything. Secure everything." It lists, for every app: git push-to-deploy,
hosting, enterprise auth, "Access control for users, roles and groups", "Governed outbound traffic", audit trail, preview/production
channels and rollbacks, and "Agent interaction through the platform MCP". Apps can also declare a database, storage, secrets, cron/queue
jobs, app API keys, "The app's own MCP endpoint", "Managed data connections" and "An AI gateway".

AppCrane already has almost all of that, self-hosted and under AGPL. The two gaps Atlas advertises are **governed / allow-listed egress**
and **admin-approved data connections** ("Admins connect Slack, Notion, Linear, GitHub, and more, then choose which apps can use each
one. Builders get the data they need without ever seeing a credential"). Those come from WorkOS **Pipes** and **Relay** (section 15).
Atlas is SaaS only (not self-hosted), which is AppCrane's main point of difference.

A related product: **AuthKit for Platforms** (Dec 2025): "Developers of platforms (hosting, vibe coding, etc.) can now embed AuthKit into
every app built on their platform" (https://workos.com/changelog/authkit-for-platforms). It works by creating a WorkOS team and
environment per hosted app over a Platform API (https://workos.com/docs/authkit/platforms.md). This is the same idea as AppCrane's
identity contract, done as a SaaS dependency. AppCrane should not adopt it: it would send every hosted app's identity to a third-party
SaaS, which is the opposite of why customers self-host.

## 1. Licensing summary (github.com/workos, verified via the GitHub API and the npm registry)

| Code | Licence | What it is | Usable in AppCrane? |
|---|---|---|---|
| `radix-ui/primitives` | MIT, "Copyright (c) 2022 WorkOS" in LICENSE; README says "Copyright © 2022-present WorkOS" | Radix UI primitives (19.5k stars) | **Yes.** Confirmed: WorkOS created and still holds copyright on Radix. `radix-ui/themes` is also MIT. |
| `@workos-inc/widgets` 1.23.1 (npm) | MIT; the tarball includes `LICENSE` and `src/`. The GitHub repo `workos/widgets` returns 404, so it is not public | React widgets that talk to the WorkOS Widgets GraphQL API. `apiHostname` is a prop (`src/workos-widgets.client.tsx:28`), default `api.workos.com`. Peer deps: react, `@radix-ui/themes`, `@tanstack/react-query`; deps include `graphql`, `graphql-request`. | The licence allows it. In practice they only work against a server that implements WorkOS's private GraphQL schema. See section 12. |
| `workos/authkit-js`, `authkit-react`, `authkit-session`, `authkit-nextjs` etc. | MIT | Client SDKs for the AuthKit hosted service | Usable, but they are clients for WorkOS endpoints. Read them for design ideas only. |
| `workos/authkit` | MIT | Example app ("The world's best login box powered by WorkOS and Radix"). It shows a hosted UI and a custom UI on the headless APIs | Could serve as a pattern library for a login page. Low value. |
| `warrant-dev/warrant` | Apache-2.0 | The OSS Zanzibar engine WorkOS acquired. Last release v1.15.1 on 2024-06-10. Its README says the OSS build "is only capable of handling low-to-moderate throughput and is best suited for POCs" | **Skip.** It is stale and WorkOS's own FGA has moved to a different, RBAC-shaped model (section 7). |
| `openfga/openfga` (not WorkOS; CNCF) | Apache-2.0 | Zanzibar-style engine, actively maintained (pushed 2026-11-20) | The engine to use if AppCrane ever needs ReBAC at scale. |
| `workos/auth.md` | MIT | Reference implementation of agentic registration (ID-JAG and claim ceremony) | Reusable as reference code for agent registration (section 14). |
| `workos/workos-audit-harness` | MIT | Audit events from Claude Code, Codex, OpenCode and others: hooks plus an mTLS ingestion proxy | Its event vocabulary is reusable. Relevant to AppCrane's coder and Crew audit. |
| `workos/radar-signals` | MIT | Browser collector that "loads a signal collection script from the WorkOS CDN" | **Useless without WorkOS.** The detection runs server-side and is proprietary. |
| `workos/emulate` | MIT (LICENSE file; GitHub reports NOASSERTION) | Local in-memory WorkOS API for tests | Not relevant. |
| `workos/scim-bridge`, `sync-engine` | MIT | SCIM migration proxy; mirrors WorkOS data into your own DB | Not relevant. |
| `workos/cli` | GitHub reports NOASSERTION; no `LICENSE` at the repo root | AI installer CLI | Unverified. Not needed. |
| Hosted AuthKit UI, Admin Portal, Radar engine, Vault, FGA service, Feature Flags service, Widgets API backend | Proprietary SaaS | | No source is available. Only the ideas can be reused. |

**Compatibility with AGPL-3.0 + commercial dual licensing:** MIT and Apache-2.0 code can both be pulled into AGPL-3.0 (Apache-2.0 is
GPLv3-compatible), and both can ship in the commercial edition too, because neither is copyleft. Obligations: keep the copyright and
permission notices (MIT); keep `NOTICE` and state changes (Apache-2.0); Apache-2.0 also carries a patent-termination clause. The CLA in
`CONTRIBUTING.md` covers contributors' code, not third-party code. Third-party MIT/Apache code does not need to be under the CLA for
dual licensing to keep working, because AppCrane never has to relicense it. It only has to keep the notices. No licence conflict was
found for anything recommended below.

## 2. Product-by-product

Legend for (b): **Has** / **Partial** / **Lacks**, measured against README.md.

### AuthKit (hosted UI, user management)
(a) Hosted, themeable sign-in and sign-up covering "email + password, social login, passkeys, MFA, magic auth, and enterprise SSO", free
to 1M MAU (https://workos.com/pricing.md). Newer additions: waitlist, step-up auth, email deliverability checks, custom subdomains, per-app
branding (changelog 2026).
(b) **Partial.** AppCrane has password + TOTP, OIDC, SAML, Google sign-in with an admin-approved sign-up queue (in effect a waitlist), and
"Require SSO sign-in". It **lacks passkeys/WebAuthn** (no `webauthn`/`passkey` in `server/`), magic links and **step-up auth**.
(c) The SDKs are MIT; the hosted UI and the backend are proprietary.
(d) Reuse the **idea** of step-up auth (section 13). Passkeys are worth a separate look (for example the MIT `@simplewebauthn/server`;
not evaluated here). Skip the hosted UI: AppCrane's login is its own.

### SSO
(a) SAML/OIDC connections, priced "$125/ea" per connection for 1-15 (https://workos.com/pricing.md). 2026 added OIDC PKCE, Private Key
JWT and self-serve OIDC configuration, plus an "SSO Sign-in Consent Screen" against login CSRF (changelog).
(b) **Has**: SAML 2.0, OIDC, Google, MFA after SSO, and fixed error codes. One gap: OIDC Private Key JWT client authentication
(unverified whether AppCrane supports it).
(c) Proprietary.
(d) Nothing to adopt beyond the Admin Portal pattern (section 3).

### Directory Sync (SCIM)
(a) SCIM provisioning from Okta, Entra, Google and others into users and groups. 2026 added SCIM request/response logs in the Dashboard
and the Admin Portal, plus bearer-token rotation in the Admin Portal (changelog Sep/Nov/Jun 2026).
(b) **Has** SCIM provisioning and group sync, and access reviews flag SCIM-managed access. **Lacks** a per-request SCIM log viewer (not
in the README).
(c) Proprietary. `scim-bridge` (MIT) is a migration proxy and not useful here.
(d) Reuse the **idea**: add a SCIM request log (last N requests with payloads and response codes) and self-serve token rotation, both
exposed through the IT setup link (section 3). Effort S.

### Admin Portal
(a) "a hosted, ready-made UI that lets a customer's IT contact set up their own identity and provisioning configuration". Intents:
`sso`, `dsync`, `audit_logs`, `log_streams`, `domain_verification`, `certificate_renewal`. "Portal links expire 5 minutes after they're
created"; dashboard setup links last 30 days, with one active at a time; `external_user_id` lets you revoke a link
(https://workos.com/docs/admin-portal.md, https://workos.com/admin-portal.md).
(b) **Lacks.** SSO, SCIM, sign-up domains and SIEM destinations are all platform-admin-only (Settings > Security).
(c) Proprietary. The SSO, Domain Verification, Directory Sync and Log Streaming widgets inside `@workos-inc/widgets` are MIT, but they
call WorkOS's API.
(d) **Build natively, reusing the design.** See section 3.

### Audit Logs and Log Streams
(a) Apps emit events (`action`, `actor`, `targets`, `context`, metadata), validated against schemas registered in the dashboard, with
idempotency keys. Export to CSV, retention "up to 10 years", and Log Streams to "Datadog, Splunk, AWS S3, Google Cloud Storage,
Microsoft Sentinel, Snowflake, Generic HTTPS" that **the customer configures** in Admin Portal
(https://workos.com/docs/audit-logs.md, https://workos.com/docs/audit-logs/log-streams.md). In Oct 2026 WorkOS started auto-generating
platform events ("session and organization membership events") into the same streams. Pricing: "$125/mo" per SIEM connection.
(b) **Partial, and strong on the platform side.** AppCrane has a tamper-evident hash-chained audit log, `actor_kind` (agent vs human), an
event timeline, and SIEM streaming to syslog, Splunk HEC, Datadog, Elastic, Sumo, Sentinel and S3 (as ECS JSON or CEF) with at-least-once
delivery. **Lacks**: (1) **an API for hosted apps to write their own audit events** into that log and chain (the only audit routes are reads:
`GET /api/audit`, `GET /api/:slug/audit` in `server/routes/logs.js`); (2) **app-scoped streams**: only a platform admin can configure a
destination; (3) Snowflake and GCS destinations.
(c) Proprietary. `workos-audit-harness` (MIT) defines an event vocabulary for coding-agent sessions.
(d) **Build natively, reusing WorkOS's event shape** (section 4). AppCrane is ahead on integrity (hash chain), so keep that.

### Fine-Grained Authorization (FGA / Warrant)
(a) Launched 2026-02-17. It "extends the existing WorkOS RBAC system" with "hierarchical, resource-scoped access control": resource types
in a hierarchy, roles scoped to a resource type, assignments, and checks ("Can this user perform this action on this resource?", "Which
resources can this user access?"). "No data migration or confusing schema DSL" (https://workos.com/docs/fga.md). Subjects today are
organization memberships and groups.
(b) **Partial.** AppCrane has per-app roles (viewer < user < admin < owner), **app-defined roles** (a flat union of up to 16 keys, which
AppCrane stores and the app enforces), and **path role rules at the gate**. It **lacks** resource-instance scoping (for example "editor
of project 42") and hierarchy.
(c) Warrant is Apache-2.0 but stale and throughput-limited, by its own README. The new WorkOS FGA is proprietary. OpenFGA is Apache-2.0 and
active.
(d) **Reuse the WorkOS FGA design (not Warrant), and build a small version natively.** See section 6. Use OpenFGA as an optional managed
sidecar only if a real app needs ReBAC at scale.

### Organizations / multi-tenancy
(a) Organizations are the B2B tenant container (members, domains, SSO connection, roles, policies) and come with an Organization
Switcher widget.
(b) **N/A or Partial by design.** An AppCrane instance serves one company. The per-tenant DB uses `org` = the email domain, for data
isolation only.
(c) n/a.
(d) **Skip organizations as a first-class object.** The only part worth taking is domain verification (section 5). An org switcher
makes no sense for internal apps on a single-company instance.

### Roles & Permissions / RBAC
(a) Environment- and org-scoped roles with permissions, role assignment from IdP groups, "Roles for Groups" and "User Groups"
(changelog Jun/Aug 2026), and multiple roles per user from SSO/SCIM.
(b) **Has** (app roles, app-defined roles, SCIM group to app access, a `deploy.production` permission). Mapping IdP groups to
**app-defined roles** is not stated in the README (unverified).
(c) Proprietary.
(d) Small idea to take: let a SCIM group grant an app-defined role (not just app access). Effort S. Verify first that it does not exist.

### Radar (bot / fraud detection)
(a) It "leverages device fingerprinting"; detections cover bots, brute force, suspicious email domains, impossible travel, repeat
sign-up, stale accounts (no sign-in in 60 days) and unrecognized devices, each set to block, challenge or notify. It also offers country
allow/block, IP-range and device custom restrictions, and SMS challenges (https://workos.com/docs/radar.md). Free for the first 1,000
checks.
(b) **Lacks** risk signals. AppCrane has a per-address credential rate limit / login throttle, `login-failed` audit rows with the reason
and IP, MFA, and 5 SSO sign-up requests per IP per hour. A grep of `server/` found no device, geo, impossible-travel or new-device logic.
(c) `radar-signals` is MIT but only loads WorkOS's CDN script; the engine is proprietary.
(d) **Build natively, reusing the detection list.** See section 7.

### Vault (EKM / BYOK)
(a) "a developer-friendly EKM to encrypt and optionally store data". It uses envelope encryption with a DEK per object, key context for
cryptographic isolation by org or user, and BYOK where "Customer CMKs encrypt data-encrypting keys (DEKs), not the data directly"
(AWS/GCP/Azure; Azure added Oct 2025). Keys are multi-region since Feb 2026 (https://workos.com/docs/vault.md,
https://workos.com/docs/vault/byok.md).
(b) **Partial.** AppCrane encrypts env vars with AES-256-GCM, supports external secret **references** (Vault, Infisical, 1Password, AWS
SSM, AWS Secrets Manager), and keeps `ENCRYPTION_KEY` in systemd-creds or AWS SM. It **lacks** envelope encryption under a customer
KMS key: the master key is a local secret, not a KMS-wrapped KEK. It also lacks per-app DEKs (unverified: the README does not say how
keys are derived per app).
(c) Proprietary.
(d) **Build natively, reusing the design**: wrap a per-app DEK with a KEK held in AWS KMS / GCP KMS / Azure Key Vault / Vault Transit
(the "ref" connections already exist). Do **not** build a general Vault-like store for app data: AppCrane's secret refs already cover
"bring your own store". Effort M. Ranked below the top 8 because external refs already meet most BYOK asks.

### Domain Verification
(a) DNS TXT proof of a domain. "Users with the verified domain who sign in with the organization's SSO connection don't need to verify
their email", and verified domains drive a "domain policy" for auth and membership (https://workos.com/docs/authkit/domain-verification.md).
Matching is exact, with no implicit subdomains.
(b) **Partial.** `oidc_allowed_domains` ("Join without approval") requires `email_verified`, plus Google's `hd` claim for Google. There is
**no DNS ownership proof**, and no domain-to-IdP routing (home-realm discovery). Anyone with platform-admin rights can type any domain.
(c) Proprietary.
(d) **Build natively** (section 5). Effort S.

### Feature Flags
(a) Flags in the dashboard, targeted at orgs or users (later "any resource"), read from the user's access token or a Node runtime
client; Slack notifications (https://workos.com/docs/feature-flags.md).
(b) **Lacks.** No flags in `server/`.
(c) Proprietary.
(d) **Skip.** Feature flags are an app concern, and the open standard is OpenFeature (flagd, Unleash and others) if AppCrane ever offers
it as a catalogue service. Delivering a flag set via an identity header would be cheap, but nobody has asked for it.

### Widgets (embeddable React components)
(a) "React components that provide complete functionality": User Management, User Profile, User Security (password/MFA/passkeys), User
Sessions, API Keys (org- or user-scoped), Organization Switcher, Directory Sync, Audit Log Streaming, SSO Connection, Domain
Verification, Pipes, Pipes Admin, Agent Vault. They are authorized by a backend-issued token with scopes such as
`widgets:users-table:manage` that "expire after one hour", localized in 90 languages and themed with Radix Themes
(https://workos.com/docs/widgets/tokens.md, the docs index). Since Jul 2026 a "Widgets API" (GraphQL) is offered for custom UI.
(b) **Lacks** components for hosted apps. AppCrane does already inject a same-origin helper (`/__appcrane/picker`) and a
`<crane-app-topbar>` custom element, which is a delivery precedent.
(c) `@workos-inc/widgets` is MIT with source in the npm tarball, but the GitHub repo is not public and the widgets need WorkOS's GraphQL
API.
(d) **Reuse the design, build natively as framework-agnostic web components.** See section 8.

### MCP auth / AuthKit for MCP / agent auth
(a) AuthKit as the OAuth 2.1 authorization server for your MCP server, with CIMD ("off by default"; DCR for backwards compatibility),
resource indicators including wildcards, org-scoped authorization, token verification and refresh rotation
(https://workos.com/docs/authkit/mcp.md). 2026 additions: "Enterprise-Managed Authorization (EMA)" for "IDP managed access to your MCP
server" (Sep 2026), "Claude auto-connect" (Nov 2026), and RFC 8693 token exchange (Nov 2026). **Agent Auth** (Sep 2026, early access)
defines "blueprints for what an agent is allowed to do" and gives agents "short-lived, tightly scoped tokens", either delegated or
autonomous. **Agent Registration** uses auth.md and ID-JAGs (https://workos.com/docs/authkit/agent-registration.md).
(b) **Mostly Has.** AppCrane's MCP has OAuth with consent, RFC 9728 protected-resource metadata, resource-bound tokens (`/api/mcp` or
`/api/mcp/apps/<slug>`, `server/routes/oauth.js:156`), DCR (`registration_endpoint`, `oauth.js:62`), refresh rotation and an "MCP: OAuth
only" mode. Crew gives agents their own tokens and audits them as agents. **Lacks**: CIMD (no `client_id_metadata_document_supported` in
`server/`), EMA / ID-JAG token exchange, and agent "blueprints" (a named scope set an agent token is issued against).
(c) `auth.md` (MIT) is reference code for ID-JAG registration. The rest is proprietary.
(d) **Build natively; reuse `auth.md` as a reference.** See section 9.

### Launched 2025-2026, beyond the list above
- **Pipes** (Dec 2025): users connect third-party accounts, and WorkOS handles "OAuth, credential management, and token refresh". It added
  API-key providers, custom providers, org-level connection sharing and multiple accounts per provider in 2026 (https://workos.com/pipes.md).
- **Relay** (Aug 2026): "Call third-party APIs on behalf of your users without handling their access tokens"; requests proxy through
  WorkOS, which swaps the credential in.
- **Agent Vault** (Nov 2026): signed-in browser sessions for agents through MCP, with saved logins captured by a widget and user takeover.
- **API Gateway** (Jun 2026, early access): "verifies API Keys at the edge and swaps them for a JWT carrying user and organization
  information". AppCrane already does this: app sign-in keys pass `forward_auth` and arrive as the same identity headers.
- **API Keys** (Oct 2025) and **User Scoped API Keys** (May 2026). AppCrane has these (app sign-in keys and personal keys, with expiry).
- **Step-up Auth** (Jul 2026). AppCrane lacks it (section 13).
- **Waitlist** (Jun/Aug 2026). AppCrane has the equivalent in its SSO sign-up approval queue.
- **Passport** (Nov 2026): "Automatic sign-in to work apps" for employees with device management. Out of scope.
- **Team Activity Logs** (Nov 2026): an audit trail of the vendor's own dashboard actions. AppCrane has this already.
- **Management MCP Server** (Jul 2026), **WorkOS CLI** (Jan 2026), **agent skills** (`npx skills add https://workos.com`), **llms.txt and
  `.md` docs**. AppCrane has a management MCP and guides. The `.well-known/agent-skills` and `.md`-per-page docs conventions are cheap to
  copy for appcrane.dev.
- **Atlas** (Nov 2026). See section 0.

## 3. Admin Portal pattern: a delegated "IT setup link"

Problem: on AppCrane only a platform admin can configure SSO, SCIM or SIEM. In larger companies the person who runs the AppCrane box
(DevOps) is not the person who owns Okta or Entra (IT/IAM). WorkOS solves the same problem with a scoped, expiring link.

Native design:
- `POST /api/admin/setup-links {intent: sso|scim|domains|siem, email?, ttl}` creates a single-active, expiring link for each intent
  (WorkOS uses 5 minutes for in-app links and 30 days for e-mailed setup links). It is stored hashed with an opaque handle, per the
  `opaque token handles` rule. The recipient signs in once (magic code to the named e-mail) and gets a **session limited to that intent**:
  they cannot see apps, secrets or users.
- Pages: IdP-specific walkthroughs (Okta, Entra, Google, generic SAML/OIDC) that show the ACS URL, entity ID and redirect URI; a **Test
  sign-in** button that runs the flow and shows the claims; SAML certificate rollover; SCIM token create/rotate plus a SCIM request log;
  domain verification (section 5); SIEM destination with a test event.
- Every change is audited as `actor_kind=human` with `via=setup-link`. The platform admin can revoke a link, which ends its sessions.
- Reuse: the design only. The Admin Portal is proprietary. The MIT widgets can serve as a **UI reference** (the source in the npm tarball
  shows the step order and states), but do not copy the components, which are Radix Themes plus WorkOS GraphQL.
- Effort **M**. Most of the pieces exist (SSO config, SCIM, SIEM settings); the new parts are the scoped session type and the wizard pages.

## 4. App-writable audit log and app-scoped log streams

- `POST /api/apps/:slug/audit-events`, authenticated by the app's `APPCRANE_IDENTITY_SECRET` (HMAC) or a per-app machine key, with a
  body shaped like WorkOS's: `action`, `occurred_at`, `actor {type,id,name}`, `targets[] {type,id,name}`, `context {location,user_agent}`,
  `metadata`, plus an `Idempotency-Key` header (WorkOS has idempotency in `docs/audit-logs.md`). AppCrane fills in the verified actor when
  the app passes along the signed identity headers of the request that caused the event. A self-asserted actor is then marked as such.
  This beats WorkOS, where the app's word is final.
- Events go into the **same hash chain** and event store, so they reach the existing SIEM streams with no new transport. Add an
  `app.audit` kind to the stream filters.
- Optional event schemas per app in `deployhub.json` (`audit.actions: [...]`): unknown actions are rejected (WorkOS requires registered
  schemas) and metadata size is capped.
- **App-scoped destinations**: let an app owner add a stream destination filtered to their app, which reuses the existing per-destination
  cursor. Snowflake and GCS can come later.
- Expose `appcrane-tenant`'s `audit(req, action, targets, metadata)` helper.
- Effort **M**. Why: internal apps that touch regulated data need an audit trail, and today each app has to invent one. AppCrane's
  hash chain and SIEM pipeline already exist. This is the cheapest high-value item.

## 5. Domain verification for SSO and auto-join

- Settings > Security > Domains: add `example.com`, and AppCrane shows a TXT record `appcrane-verification=<random>`. A job checks DNS
  (via `dns.resolveTxt`, against more than one resolver) and marks the domain verified. Matching is exact, with no implicit subdomains,
  as at WorkOS.
- Use it in four places: (1) only **verified** domains may appear in `oidc_allowed_domains` as domain entries (single full addresses stay
  allowed); (2) **home-realm discovery**: a login e-mail on a verified domain is sent straight to that domain's IdP; (3) users on a
  verified domain that is bound to an IdP are refused password sign-in (a per-domain form of "Require SSO"); (4) SAML/OIDC assertions for
  an e-mail on a domain bound to a *different* IdP are refused (this protects SSO account linking).
- Re-verify periodically and alert when the record disappears.
- Effort **S**.

## 6. Resource-scoped permissions for hosted apps (FGA-lite)

WorkOS's new FGA design fits AppCrane better than Warrant's Zanzibar model: resource types in a hierarchy, roles scoped to a type, and
assignments to users or groups.
- `deployhub.json`: `"authz": {"types": {"workspace": {}, "project": {"parent": "workspace"}}, "roles": {"project-editor": {"type":
  "project", "permissions": ["project:edit"]}}}`.
- API (app-to-AppCrane over the internal network, HMAC-authenticated): register a resource (`type, id, parent`), assign/unassign, and
  `check(user, permission, resource)` / `list-resources(user, type)`.
- Store it in SQLite on the platform side so it appears in **access reviews** and **audit**, and so a SCIM group revocation cascades.
- Leave tuples and a DSL out. If an app genuinely needs relationship-based access at scale, offer **OpenFGA (Apache-2.0)** as a catalogue
  service like the managed databases.
- Effort **L**. Value is lower for internal apps than for B2B SaaS, so it ranks lower.

## 7. Sign-in risk signals (Radar-style)

Most AppCrane users sign in through an IdP, which carries its own risk engine. The value is in password, API-key and sign-up paths, and
in the AppCrane MFA step.
- **Unrecognized device**: set a device cookie (an opaque random ID, HttpOnly) and keep a per-user device list. On a sign-in from a new
  device + UA-family + IP /24, e-mail the user and record a `login-new-device` event (it flows to the SIEM). Reuses the remember-device
  table.
- **Brute force / credential stuffing**: per-account failure counter (not only per-IP), progressive delay, and a lock with admin unlock;
  alert on N failures across many accounts from one ASN.
- **Impossible travel / country rules**: needs IP geolocation. MaxMind GeoLite2 needs an account and has EULA terms; DB-IP Lite is
  CC BY 4.0; check the licence before bundling (unverified). Keep it optional: "allowed countries" for platform admins, plus a
  travel-speed check between consecutive sign-ins.
- **Stale accounts**: there is no sign-in in 60 days, so flag the account in access reviews and optionally deactivate it. This mostly
  reuses access reviews.
- **Challenge action**: escalate to AppCrane TOTP when enrolled, otherwise block and notify.
- Effort **M**. Skip bot fingerprinting: Turnstile/hCaptcha are SaaS, and this is an internal platform.

## 8. Drop-in components for hosted apps on top of the identity contract

Hosted apps are any stack (Node, PHP, static SPAs), so ship **web components** rather than React-only widgets:
- Serve `/__appcrane/widgets.js` on each app's own host, the same way `/__appcrane/picker` is served. Because it is same-origin, the
  components call `/__appcrane/api/...` with the existing session cookie, so no token plumbing is needed. Server-rendered apps can also
  request a short-lived **widget token** scoped like WorkOS's (for example `widgets:members:manage`, 1 h).
- Components, in order of usefulness:
  1. `<crane-user-menu>`: avatar, name, app role, sign out, link to AppCrane account.
  2. `<crane-app-members>` (owner/admin): list members, grant/revoke access, assign **app-defined roles**, approve access requests. This
     replaces the "build an admin page" step every internal app goes through.
  3. `<crane-request-access>`: for users with no role; posts an access request.
  4. `<crane-sessions>`: list and revoke your own sessions. This **needs a new API**: no per-user session list/revoke route was found in
     `server/routes`.
  5. `<crane-app-keys>`: create, list and revoke your app sign-in keys (`dhk_uak_*`) for this app.
  6. `<crane-security>`: MFA enrol/reset (and passkeys later).
  Skip the org switcher (single company per instance).
- Theming through CSS custom properties. Use no framework at runtime, or a small Lit build (Lit is BSD-3-Clause, so compatible). Radix
  (MIT) is fine if a React build is also wanted.
- Every action goes through the same authz as the dashboard. The audit row records `via=widget` and the app slug.
- Reuse: the **design** (the component list, the scope-per-widget token, one-hour expiry). Do not wire in `@workos-inc/widgets`:
  emulating WorkOS's private GraphQL schema would tie AppCrane to a schema it does not control, and it forces React, Radix Themes and
  react-query into every app.
- Effort **M** (L if sessions and passkeys are included).

## 9. MCP auth: CIMD, EMA and agent blueprints

- **CIMD** (Client ID Metadata Document): the MCP spec added it in Nov 2025, per WorkOS's MCP doc. Accept a URL `client_id`, fetch and
  validate the document (SSRF-safe, cached), and advertise `client_id_metadata_document_supported`. Keep DCR. Effort S-M.
- **Enterprise-Managed Authorization**: accept an IdP-issued ID-JAG through the RFC 8693 / RFC 7523 grant, so a company's IdP can grant
  AppCrane MCP (and the app MCP front doors) without per-user consent screens. Use the MIT `workos/auth.md` repo as reference code. Effort M.
- **Agent blueprints**: a named, owner-approved scope set (for example `deploy:sandbox`, `logs:read`, one app) that Crew/agent tokens are
  issued against, with short-lived tokens. This generalises the current per-key read-only flag. Effort M.

## 10-12. Items deliberately not recommended
- AuthKit hosted UI, AuthKit for Platforms and Organizations: they would make a SaaS a dependency of a self-hosted product, and the
  organization model has no meaning on a single-company instance.
- Warrant OSS: stale (last release 2024-06) and throughput-limited, by its own README.
- `radar-signals`, `emulate`, `scim-bridge`, `sync-engine`: they only work against WorkOS.
- Feature Flags: an app concern; point to OpenFeature.
- Passport and Agent Vault (browser sessions for agents): out of scope for a deploy platform.

## 13. Step-up authentication
WorkOS: "makes a user re-verify their session before performing a sensitive action" (https://workos.com/changelog/step-up-auth).
For AppCrane: require a fresh TOTP or IdP re-auth (OIDC `prompt=login` + `max_age=0`, SAML `ForceAuthn`) within N minutes before
revealing a production secret, deleting an app, promoting to production, rotating `ENCRYPTION_KEY`, changing SSO or SIEM settings, or
issuing API keys. Expose `X-AppCrane-Auth-Time` and `X-AppCrane-Auth-Methods` (signed) so hosted apps can ask for step-up through
`/__appcrane/step-up?return=`. Effort **S-M**.

## 14. Agent registration (auth.md)
`workos/auth.md` (MIT) is a protocol and reference implementation for agents to register with a service and optionally be bound to a user
through a claim ceremony. AppCrane's onboarding keys and Crew registration do a similar job. Watch this as a standard, and consider
publishing an `AUTH.md` plus `.well-known` metadata for AppCrane's MCP once ID-JAG support exists (section 9). No action is needed now.

## 15. Connections broker (Pipes / Relay pattern), the Atlas gap
Atlas's pitch: "Connect your company's tools once. Every app can use them." Pipes handles OAuth, storage and refresh. Relay proxies the
call and swaps the credential in, so the app never holds the token.
For AppCrane: the **LLM gateway** already proves the model (the real key never enters the container). Generalise it into a
**connections gateway**: a platform admin connects Slack, GitHub, Jira, Google or Notion (OAuth app or API key), chooses which apps may
use each connection and with which scopes, and the app calls `http://appcrane-gateway/conn/<name>/...` with its identity. AppCrane injects
the credential (an org-level credential, or the calling user's own connected account), rate-limits the call and audits it without bodies.
Add **allow-listed egress** (a default-deny outbound policy per app, with the gateway as the path out) to match "Governed outbound traffic".
Effort **L**. This is the main capability Atlas markets that AppCrane lacks.

---

## Ranked recommendations (top 8)

| # | What | Build / reuse | Why | Effort |
|---|---|---|---|---|
| 1 | App-writable audit API + app-scoped SIEM streams (sec. 4) | Build natively; reuse WorkOS's event shape (action/actor/targets/context/metadata, schemas, idempotency) | Every regulated internal app needs an audit trail. AppCrane already has the hash chain and the SIEM pipeline, so this is a small step for a lot of value. | M |
| 2 | Delegated IT setup link (Admin Portal pattern) for SSO, SCIM token + logs, domains, SIEM (sec. 3) | Build natively; design only (Admin Portal is proprietary) | Removes the platform-admin bottleneck where IAM and DevOps are different teams. | M |
| 3 | Connections gateway + allow-listed egress (Pipes/Relay pattern) (sec. 15) | Build natively; generalise the LLM gateway | The main feature WorkOS Atlas, a direct competitor launched 2026-11-16, advertises that AppCrane lacks. | L |
| 4 | Drop-in web components for hosted apps: user menu, app members/roles, request access, my sessions, app keys (sec. 8) | Build natively as web components served from `/__appcrane/`; reuse the WorkOS widget list and scoped-token design, not `@workos-inc/widgets` (MIT, but bound to WorkOS's private GraphQL API, React and Radix Themes) | Every internal app rebuilds a member/role admin page. The identity contract makes this almost free for app authors. | M |
| 5 | Step-up auth for sensitive actions, exposed to apps through signed auth-time headers (sec. 13) | Build natively | Secret reveal, production promote and delete currently trust a session that may be 24 h old. A small change with SOC 2 value. | S |
| 6 | DNS-verified domains: gate auto-join, home-realm discovery, per-domain SSO enforcement (sec. 5) | Build natively | Today any typed domain can auto-join. Verification closes the gap and enables IdP routing. | S |
| 7 | Sign-in risk signals: new-device e-mail, per-account brute-force lock, stale accounts, optional country/travel rules (sec. 7) | Build natively; reuse the Radar detection list (`radar-signals` is MIT but only a client for the WorkOS CDN) | Covers password, API-key and sign-up paths that the IdP does not protect. Events feed the existing SIEM stream. | M |
| 8 | MCP auth: CIMD, then Enterprise-Managed Authorization (ID-JAG / RFC 8693), then agent blueprints (sec. 9) | Build natively; use `workos/auth.md` (MIT) as reference code | Keeps the agent-first positioning current with the MCP spec and lets the IdP grant MCP access without per-user consent. | M |

Next after the top 8: KMS-wrapped per-app DEKs (BYOK, M); FGA-lite resource roles (L), with OpenFGA (Apache-2.0) as an optional
service; a SCIM group granting app-defined roles (S); passkeys (M).
Skip: hosted AuthKit, AuthKit for Platforms, Organizations/org switcher, Feature Flags, Warrant OSS, Passport, Agent Vault.

## Unverified
- Whether AppCrane already maps SCIM/IdP groups to **app-defined roles** (README covers group-to-app access only).
- Whether AppCrane derives per-app keys from `ENCRYPTION_KEY` (the README does not say), which affects the BYOK design.
- Whether AppCrane's OIDC client supports `private_key_jwt` client authentication.
- The `workos/cli` licence (GitHub reports NOASSERTION; no root LICENSE was found). It is not used in any recommendation.
- Whether the `@workos-inc/widgets` source in the npm tarball is complete enough to build from (only `src/` and `apiHostname` were
  checked). Not relied on.
- The licence terms of IP-geolocation databases (MaxMind GeoLite2 EULA, DB-IP Lite CC BY 4.0) were not re-read for this note.
- Atlas details beyond its product page and changelog: the announcement blog (https://workos.com/blog/atlas-apps) and the keynote were
  not read, and pricing and self-hosting are unknown. The product page says only "Request early access".
- The internals of WorkOS FGA (consistency, latency) were not examined; only the overview doc was read.
- Agent Auth docs beyond the changelog entry were not read (early access).
- The 2025 launch-week blog posts were not read individually; 2025-2026 launches were taken from the changelog index, which lists the
  100 most recent entries (back to Sep 2025).
