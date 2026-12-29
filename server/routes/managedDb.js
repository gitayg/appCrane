import { Router } from 'express';
import { isAppOwnerOrPlatformAdmin, isAppOwnerAdminOrPlatformAdmin } from '../services/permissions.js';
import { getDb } from '../db.js';
import { SANDBOX_TENANT, getSeparateSandboxDb, envForTenant, SEPARATE_SANDBOX_DB_NOTE } from '../services/sandboxDb.js';
import { requireAuth, requireAppUser, requireAppAccess, requirePlatformAdmin } from '../middleware/auth.js';
import { auditMiddleware, logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import log from '../utils/logger.js';
import { requireStepUp, assertStepUp } from '../services/stepUp.js';
import { createReadLogin, queryDatabase, readLoginViews, removeReadLogin } from '../services/managedDbRead.js';
import { checkCapability, recordImplicit, neededEngine } from '../services/capabilities/enforce.js';

/**
 * Managed databases — the HTTP surface.
 *
 * WHY THIS EXISTS. 22 of the catalogue's 61 images need an external database
 * and 503 without one: linuxserver/bookstack's own docs open with "This
 * application is dependent on a MariaDB database", so a one-click BookStack
 * install produced a blank page. The platform now runs ONE shared Postgres and
 * ONE shared MariaDB, and hands each app its OWN database and its OWN user
 * inside them.
 *
 * THIS FILE DOES NOT ISOLATE ANYTHING. That has to be said plainly, because the
 * usual instinct — "the app can only reach its own database because of the
 * network" — is false here, and reading it as true is how this feature gets
 * built wrong.
 *
 * server/services/docker.js:18-40 puts every app container on ONE shared
 * network with `enable_icc=false`, so the daemon drops container-to-container
 * traffic (a deliberate v2.42.1 fix: before it, any compromised app could reach
 * a sibling's origin behind Caddy with no auth, no audit, no rate limit). Apps
 * therefore cannot reach a database container over the docker network at all;
 * they reach it through the host gateway, the same route that already carries
 * CRANE_INTERNAL_URL=http://host.docker.internal:<port> (deployer.js:1349,
 * addHostGateway at :1382).
 *
 * The consequence is the whole security model: ANY container with the host
 * gateway can open a socket to the database server. Network isolation is not
 * available and is not coming — a network per app was considered and rejected
 * in docker.js because Docker's default address pools run out at 16-31
 * networks and the failure lands mid-deploy as an unrelated-looking subnet
 * error. So isolation lives INSIDE the engine (REVOKE ALL ON DATABASE … FROM
 * PUBLIC, REVOKE ALL ON SCHEMA public FROM PUBLIC, a NOSUPERUSER NOCREATEDB
 * role, per-database MariaDB grants), in server/services/managedDb.js. Nothing
 * in this router should be read as providing it.
 *
 * WHAT THIS FILE IS RESPONSIBLE FOR:
 *   1. Per-app authorization — who may create a database for WHICH app.
 *   2. Keeping the generated password server-side. The engine's provision()
 *      returns the password AND a `url` with it inline, by design, because the
 *      deployer needs both. This router discards that return value unread and
 *      builds every response from listForApp(), which never decrypts. See
 *      publicView().
 *   3. Naming the provisioning SCOPE, so multitenancy has somewhere to land.
 *
 * A NOTE ON THE PROSE BELOW. The per-route comments say "the app-user tier" and
 * "the app-access tier" rather than naming the middleware, and that is not
 * style. scripts/check-route-authz.mjs treats the literal strings
 * `requireAppAccess` / `requireAppUser` ANYWHERE in a route's block — comments
 * included — as evidence the route is guarded. With the names written out in
 * these doc comments, deleting the real guard from a route declaration left the
 * watchdog reporting OK (measured, twice). Keep the identifiers out of the
 * comments so the watchdog stays able to fail on a removed guard;
 * test/managed-db-routes.test.js covers the same ground from the other side.
 */

const router = Router();

router.use(requireAuth);

/**
 * The engine module, loaded on first use rather than at import.
 *
 * Dynamic import inside a handler is this repo's existing convention for
 * service dependencies (deployer.js:1345 does it for appServiceToken.js). Here
 * it also means an instance whose managed-database engine is unavailable fails
 * on these three routes instead of failing to boot.
 */
let enginePromise = null;
async function engineModule() {
  if (!enginePromise) {
    enginePromise = import('../services/managedDb.js').catch(() => {
      enginePromise = null; // don't cache the failure — a later request retries
      throw new AppError(
        'Managed databases are not available on this instance',
        503, 'MANAGED_DB_UNAVAILABLE'
      );
    });
  }
  return enginePromise;
}

/**
 * Test seam: swap the engine for a double. Not used by production code.
 *
 * Not a convenience. provision() calls ensureServer(), which docker-runs a real
 * Postgres or MariaDB container; a test suite that exercised the live engine
 * would pull images and hold ports. The double lets these routes be tested for
 * the two things they are actually responsible for — authorization, and not
 * leaking the credential — without that. test/managed-db-routes.test.js also
 * asserts the real module still exports what this file calls, so the double
 * cannot drift away from the engine unnoticed.
 */
export function __setEngineForTests(mod) {
  enginePromise = mod ? Promise.resolve(mod) : null;
}

/**
 * The provisioning scope, in the shape services/managedDb.js documents:
 * `{ appId, tenant }`, where tenant is null today — the app itself — and is
 * the dimension multitenancy will fill in. namesForScope() hashes the tenant
 * into the database and role names, so nothing downstream assumes the app is
 * the only dimension.
 *
 * `tenant` stays null here and the API REFUSES to accept one from the client —
 * see assertNoTenantScope(). A tenant dimension without an authorization model
 * for it is an IDOR with a nice name on it: user A would ask for tenant B's
 * database and this router has nothing to check that against. When per-tenant
 * provisioning ships, the check that authorizes the tenant ships with it.
 */
function scopeFor(app) {
  return { appId: app.id, tenant: null };
}

function assertNoTenantScope(tenant) {
  if (tenant !== undefined && tenant !== null) {
    throw new AppError(
      'Per-tenant databases are not implemented yet — provisioning is per-app. Omit `tenant`.',
      400, 'TENANT_SCOPE_UNSUPPORTED'
    );
  }
}

/**
 * A managed_databases row as the outside world may see it.
 *
 * Built field by field from an explicit list rather than by spreading the row.
 * listForApp() already selects only non-secret columns, but this router should
 * not be the thing that breaks if that SELECT ever becomes `SELECT *` — the
 * password_enc column is one careless edit away from a response body.
 *
 * THERE IS NO PASSWORD FIELD AND NONE SHOULD BE ADDED, in plaintext or
 * encrypted form. The credential is generated on the server, stored encrypted
 * (services/encryption.js) and injected into the container's environment at
 * deploy time. A response carrying it would put a live database credential into
 * a browser tab, then a screenshot, then a support ticket — and it buys
 * nothing, because no supported workflow asks a human to type it anywhere. An
 * app that needs it already has it in its own env.
 *
 * Host and port are omitted for the same reason they are not needed: the deploy
 * injects them. What a human wants from this endpoint is which engine, which
 * database, which user — exactly what is here.
 */
function publicView(row, app, tls = null, read = null) {
  const env = envForTenant(row.tenant);
  return {
    engine: row.engine,
    database: row.db_name,
    username: row.db_user,
    created_at: row.created_at,
    // 'production' for the app's own database (which sandbox shares unless
    // "Separate sandbox database" is on), 'sandbox' for the sandbox's own.
    env,
    scope: { app: app.slug, tenant: env ? null : (row.tenant || null) },
    // Transport security, by name and date only (managedDb.tlsView): whether
    // TLS + a client certificate is required or merely offered, when the
    // certificate expires, and the per-login limits. Picked field by field
    // for the same reason as everything above — no key, no file path, no
    // certificate body ever reaches a response.
    tls: tls?.tls ?? null,
    client_cert_expires_at: tls?.client_cert_expires_at ?? null,
    connection_limit: tls?.connection_limit ?? null,
    statement_timeout_s: tls?.statement_timeout_s ?? null,
    read_login: read, // managedDbRead.readLoginView: names and dates
  };
}

/** This app's managed databases, across engines and (later) tenants. */
function listPublic(svc, app) {
  const reads = readLoginViews(app.id);
  return svc.listForApp(app.id).map((row) => publicView(row, app, typeof svc.tlsView === 'function' ? svc.tlsView(row) : null, reads.get(row.id) || null));
}

/**
 * Which database each environment's NEXT deploy or restart connects to, by
 * name. Sandbox reads the shared database unless the setting is on; a sandbox
 * database left over from turning it off is listed in `databases` but appears
 * here under neither env, which is how the card tells the owner it is unused.
 */
function databasesByEnv(databases, separate) {
  const shared = databases.filter((d) => d.env === 'production').map((d) => d.database);
  const own = databases.filter((d) => d.env === 'sandbox').map((d) => d.database);
  return { production: shared, sandbox: separate ? own : shared };
}

function sandboxDbFields(req, databases) {
  const separate = getSeparateSandboxDb(getDb(), req.appRow.id);
  return {
    separate_sandbox_db: separate,
    can_change_separate_sandbox_db: isAppOwnerAdminOrPlatformAdmin(req.user, req.appRow),
    can_drop_database: isAppOwnerOrPlatformAdmin(req.user, req.appRow),
    by_env: databasesByEnv(databases, separate),
    separate_sandbox_db_note: SEPARATE_SANDBOX_DB_NOTE,
  };
}

/**
 * Re-throw an engine failure without echoing its message.
 *
 * The engine builds SQL that contains the generated password (provisionSql's
 * `CREATE ROLE … LOGIN PASSWORD '<pw>'`), and runAdminSql throws with the
 * command's output on failure. Passing err.message through would be a credible
 * route from "the database server hiccuped" to "the password is in the user's
 * browser console". An AppError is the engine author's deliberate,
 * caller-facing text and passes through; anything else becomes a fixed 502.
 */
function rethrowEngineError(err) {
  if (err instanceof AppError) throw err;
  // Opaque to the CALLER, never to the operator. Withholding the detail from an
  // HTTP response is the right call; withholding it from the server's own log
  // was not, and it is why a failed provision used to be undiagnosable from
  // either side. managedDb.js redacts the generated password at the throw site,
  // so what lands here is safe to write down.
  log.error(`managed database engine error: ${err.message}`);
  throw new AppError(
    'The managed database engine failed to complete the request',
    502, 'MANAGED_DB_ENGINE_ERROR'
  );
}

/** Query params, read without req.query — see the note in the DELETE handler. */
function queryOf(req) {
  return new URL(req.url, `http://${req.headers.host}`).searchParams;
}

/**
 * Validate against the engine's own list rather than a copy of it. A second
 * allowlist in this file would be one more thing to keep in sync with the
 * module that turns the string into container and SQL identifiers.
 */
function assertKnownEngine(svc, engine) {
  if (!svc.SUPPORTED_ENGINES.includes(engine)) {
    throw new AppError(
      `engine must be one of: ${svc.SUPPORTED_ENGINES.join(', ')}`,
      400, 'INVALID_ENGINE'
    );
  }
}

/**
 * POST /api/apps/:slug/database — provision this app's database.
 *
 * Gated by the app-USER tier, not the app-access tier. Creating a database
 * issues a credential that will be injected into the app's environment, which
 * puts it in the same class as env vars and backups: assigned app users only,
 * and assignment is authoritative for every role including platform_admin
 * (auth.js:212). An unassigned admin gets the actionable "assign yourself"
 * error rather than a silent capability — the v2.39.0 guardrail, applied to a
 * new resource that would otherwise have quietly opted out of it.
 *
 * Idempotent: the engine returns the existing database for a scope rather than
 * creating a second one or rotating the credential out from under a running
 * container. An app may hold one database per engine, so asking for mariadb
 * when postgres exists provisions the second rather than erroring — that is the
 * engine's model (rows key on app + tenant + engine), not a special case here.
 */
router.post('/:slug/database', requireAppUser, auditMiddleware('managed-db-provision'), async (req, res) => {
  const body = req.body || {};
  assertNoTenantScope(body.tenant);

  const svc = await engineModule();
  const engine = String(body.engine || '').toLowerCase();
  assertKnownEngine(svc, engine);

  const scope = scopeFor(req.appRow);
  // Capability approvals: an engine the app does not have yet needs an
  // approved managed_database grant, or a platform admin (recorded as one).
  const dbCheck = checkCapability(getDb(), { app: req.appRow, user: req.user, capability: 'managed_database', needed: neededEngine(getDb(), req.appRow, engine) });
  try {
    // The return value is DELIBERATELY DISCARDED. provision() resolves to the
    // full connection details including the plaintext password and a URL with
    // it embedded — the deployer's input, not an API response. Never bind it to
    // a variable here; the response is rebuilt from listForApp(), which does
    // not decrypt anything.
    await svc.provision(scope, engine);
  } catch (err) {
    rethrowEngineError(err);
  }
  recordImplicit(getDb(), { app: req.appRow, user: req.user, via: 'api', channel: req.auth_kind }, [dbCheck]);

  const databases = listPublic(svc, req.appRow);
  res.json({
    database: databases.find((d) => d.engine === engine) || null,
    databases,
    message:
      'Database ready. The credential is stored encrypted and injected into the '
      + 'container environment on the next deploy — it is deliberately not returned here.',
  });
});

/**
 * GET /api/apps/:slug/database — what this app currently has provisioned.
 *
 * Gated by the app-ACCESS tier, one step below the write. This mirrors
 * backups.js, where creating a backup takes the app-user tier and listing them
 * takes app-access: the read returns identifiers (engine, database name, user)
 * and no credential, so it is app info rather than app secrets. Either way it
 * is per-app — a logged-in user with no relationship to this app gets 403.
 *
 * 200 with an empty list rather than 404 when nothing is provisioned: "this app
 * has no database" is an answer, and the UI needs to distinguish it from "no
 * such app", which the app-access gate already 404s.
 */
router.get('/:slug/database', requireAppAccess, async (req, res) => {
  const svc = await engineModule();

  let databases;
  try {
    databases = listPublic(svc, req.appRow);
  } catch (err) {
    rethrowEngineError(err);
  }

  let mongoFips = null;
  if (databases.some((d) => d.engine === 'mongo')) {
    const fipsMongo = await import('../services/fipsMongo.js');
    const s = fipsMongo.mongoFipsStatus();
    mongoFips = { mode: s.mode ?? null, server_edition: s.server_edition ?? null, ok: Boolean(s.ok), settings_path: fipsMongo.SETTINGS_PATH };
  }
  res.json({ databases, engines: svc.SUPPORTED_ENGINES, mongo_fips: mongoFips, ...sandboxDbFields(req, databases) });
});

/**
 * DELETE /api/apps/:slug/database?engine=<engine>&confirm=<slug>[&env=sandbox]
 *
 * `env=sandbox` targets the sandbox's own database ("Separate sandbox
 * database"), which turning the setting off deliberately leaves in place.
 * Without it the app's shared database is the target, as before. The same
 * owner-or-platform-admin rule covers both: the sandbox database is the app's
 * data too, and the 2026-10-06 rule is about who may destroy data.
 *
 * Drops the database and its login role. Destructive and unrecoverable, so it
 * takes an explicit confirmation in addition to authorization — a DELETE
 * reachable by URL alone is a DELETE reachable by a mistyped path in a script.
 * `engine` is required rather than defaulted: an app may hold both, and
 * guessing which one to destroy is not a thing this endpoint should do.
 */
router.delete('/:slug/database', requireAppUser, auditMiddleware('managed-db-deprovision'), async (req, res) => {
  // Security audit 2026-10-06, M2: the database is shared by sandbox and
  // production, so dropping it destroys production data.
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow)) {
    throw new AppError('Only the app owner or a platform admin can drop the app database', 403, 'FORBIDDEN');
  }
  const svc = await engineModule();

  // Parsed from the URL (from when the app-access middleware shadowed Express's
  // req.app and broke req.query; the row is on req.appRow now).
  const q = queryOf(req);
  const engine = String(q.get('engine') || '').toLowerCase();
  assertKnownEngine(svc, engine);

  if (q.get('confirm') !== req.appRow.slug) {
    throw new AppError(
      `Deprovisioning destroys this database and its data. Pass confirm=${req.appRow.slug} to proceed.`,
      400, 'CONFIRM_REQUIRED'
    );
  }

  const envParam = q.get('env');
  if (envParam !== null && envParam !== 'production' && envParam !== 'sandbox') {
    throw new AppError('env must be production or sandbox', 400, 'VALIDATION');
  }
  const sandboxTarget = envParam === 'sandbox';
  const scope = sandboxTarget ? { appId: req.appRow.id, tenant: SANDBOX_TENANT } : scopeFor(req.appRow);
  let removed;
  try {
    removed = await svc.deprovision(scope, engine);
  } catch (err) {
    rethrowEngineError(err);
  }

  res.json({
    removed: Boolean(removed),
    databases: listPublic(svc, req.appRow),
    message: removed
      ? (sandboxTarget
        ? 'Sandbox database and user removed. If Separate sandbox database is still on, the next sandbox deploy or restart creates a new empty one.'
        : 'Database and user removed. The app will lose its connection on the next deploy.')
      : `No ${engine} ${sandboxTarget ? 'sandbox ' : ''}database was provisioned for this app.`,
  });
});

/**
 * Read-only access (services/managedDbRead.js), for the app owner and platform
 * admins. POST answers with the credential once: the deliberate exception to
 * publicView's rule, because this login exists to be used by something outside
 * the app. Production needs a recent sign-in, like revealing one of its secrets.
 */
function readTarget(req, src) {
  const env = src.env ?? 'production';
  if (env !== 'production' && env !== 'sandbox') throw new AppError('env must be production or sandbox', 400, 'VALIDATION');
  return { env, engine: src.engine || undefined };
}
const readFailed = (err) => rethrowEngineError(err);

router.post('/:slug/database/read-login', requireAppUser, async (req, res) => {
  const target = readTarget(req, req.body || {});
  if (target.env === 'production') assertStepUp(req, 'reveal_production_secret', req.appRow);
  res.set('Cache-Control', 'no-store');
  res.json(await createReadLogin(req.user, req.appRow, target).catch(readFailed));
});

router.delete('/:slug/database/read-login', requireAppUser, async (req, res) => {
  const q = queryOf(req);
  res.json(await removeReadLogin(req.user, req.appRow, readTarget(req, { env: q.get('env') ?? undefined, engine: q.get('engine') })).catch(readFailed));
});

router.post('/:slug/database/query', requireAppUser, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(await queryDatabase(req.user, req.appRow, { ...readTarget(req, req.body || {}), sql: req.body?.sql }).catch(readFailed));
});

/**
 * GET /api/managed-db/servers — are the shared engines up?
 *
 * A SEPARATE, NAMED router, mounted at /api/managed-db. The default export
 * above is mounted at /api/apps, where its `/:slug/database` pattern would
 * match `/servers/...`-shaped paths and, worse, treat "servers" as a slug. This
 * is not an app-scoped resource: there is one Postgres and one MariaDB for the
 * whole platform, so it is gated by the platform-admin tier and has no :slug at
 * all.
 *
 * READ ONLY, AND IT MUST STAY THAT WAY. The engine's serverStatus() issues
 * `docker inspect` and nothing else — deliberately not ensureServer(), which
 * would docker-run a database container. A dashboard polls this endpoint; an
 * endpoint that provisions infrastructure as a side effect of being looked at
 * is a footgun, not a status check.
 *
 * NO CREDENTIAL APPEARS HERE. managed_db_servers stores the superuser password
 * encrypted; serverStatus() selects columns by name and never decrypts. The
 * same rule as publicView() above: nothing password-shaped, in any form.
 */
export const serversRouter = Router();

/**
 * GET/PUT /api/managed-db/settings — the platform-wide limits
 * (services/managedDbSettings.js): per-login connection cap, Postgres
 * max_connections, per-login statement timeout, and the failed-login alert
 * threshold. Platform admin only: one value applies to every app's login.
 *
 * The write takes effect on each login's next deploy or restart (that is when
 * secureLogin() re-applies the policy), and max_connections when the engine
 * next recreates the shared Postgres container — the response says so, because a settings page that
 * reads as instant would be lying about both.
 */
serversRouter.get('/settings', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const { getManagedDbSettings, SETTINGS_SPEC } = await import('../services/managedDbSettings.js');
  res.json({ settings: getManagedDbSettings(getDb()), spec: SETTINGS_SPEC });
});

serversRouter.put('/settings', requireAuth, requirePlatformAdmin, async (req, res) => {
  const { getManagedDbSettings, setManagedDbSettings, SETTINGS_SPEC } = await import('../services/managedDbSettings.js');
  const db = getDb();
  const body = req.body || {};
  const patch = {};
  for (const k of Object.keys(SETTINGS_SPEC)) if (body[k] !== undefined) patch[k] = body[k];
  if (!Object.keys(patch).length) {
    throw new AppError(`Supply at least one of: ${Object.keys(SETTINGS_SPEC).join(', ')}`, 400, 'VALIDATION');
  }
  const before = getManagedDbSettings(db);
  let settings;
  try {
    settings = setManagedDbSettings(db, patch, req.user.id);
  } catch (e) {
    throw new AppError(e.message, 400, 'VALIDATION');
  }
  logAudit(req.user.id, null, 'managed-db-settings-change', { from: before, to: settings });
  res.json({
    settings,
    spec: SETTINGS_SPEC,
    note: 'Per-login limits reach each login on its app\'s next deploy or restart. '
      + 'A new Postgres max_connections takes effect when the shared Postgres is next recreated, '
      + 'which AppCrane does on the next provision, deploy or restart that needs it. '
      + 'The same goes for pg_stat_statements: turning it on or off recreates the shared Postgres once '
      + '(data is kept; open connections drop and reconnect).',
  });
});

/**
 * MariaDB data-at-rest encryption (services/managedDbEncryption.js). Platform
 * admin only: there is one MariaDB server and one key for every app's data.
 *
 *   GET  /encryption              state + live progress (read-only; never
 *                                 starts the server; never returns the key)
 *   PUT  /encryption              { enabled: true } | { enabled: false, confirm: true }
 *                                 recreates the running server once
 *   POST /encryption/unload-key   { delete_key?: boolean } — refused (409)
 *                                 unless the RUNNING server reports nothing
 *                                 encrypted; the engine enforces it, not this
 *                                 router
 */
function rethrowEncryptionError(err) {
  if (err?.code === 'CONFIRM_REQUIRED') throw new AppError(err.message, 400, 'CONFIRM_REQUIRED');
  if (err?.code === 'ENCRYPTION_IN_USE') throw new AppError(err.message, 409, 'ENCRYPTION_IN_USE');
  rethrowEngineError(err);
}

serversRouter.get('/encryption', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const svc = await engineModule();
  try {
    res.json(await svc.mariadbEncryptionStatus());
  } catch (err) {
    rethrowEncryptionError(err);
  }
});

serversRouter.put('/encryption', requireAuth, requirePlatformAdmin, async (req, res) => {
  const body = req.body || {};
  if (typeof body.enabled !== 'boolean') throw new AppError('enabled (boolean) is required', 400, 'VALIDATION');
  const svc = await engineModule();
  let result;
  try {
    result = await svc.setMariadbEncryption(body.enabled, { confirm: body.confirm === true, userId: req.user.id });
  } catch (err) {
    rethrowEncryptionError(err);
  }
  logAudit(req.user.id, null, 'managed-db-encryption-change', { engine: 'mariadb', enabled: body.enabled, restarted: result.restarted });
  res.json({
    ...result.status,
    restarted: result.restarted,
    note: result.restarted
      ? 'The MariaDB server was restarted on its existing data; connections open at that moment dropped once. '
        + (body.enabled ? 'Existing tables are being encrypted in the background.' : 'Tables are being decrypted in the background; the key stays loaded until that is finished.')
      : 'Saved. It applies when the MariaDB server is next created.',
  });
});

serversRouter.post('/encryption/unload-key', requireAuth, requirePlatformAdmin, async (req, res) => {
  const deleteKey = req.body?.delete_key === true;
  const svc = await engineModule();
  let status;
  try {
    status = await svc.unloadMariadbEncryptionKey({ deleteKey, userId: req.user.id });
  } catch (err) {
    rethrowEncryptionError(err);
  }
  logAudit(req.user.id, null, 'managed-db-encryption-key-unload', { engine: 'mariadb', deleted: deleteKey });
  res.json(status);
});

/**
 * Logins that can still sign in with a password alone
 * (services/managedDbPasswordOnly.js), and the per-login conversion.
 * Platform admin only: the list spans every app.
 *
 *   GET  /logins/password-only            SQLite only, never starts a server
 *   POST /logins/:id/require-certificate  :id is managed_databases.id; converts
 *                                         that row's owner and `_app` logins
 *                                         (managedDb.requireCertificate)
 *   POST /logins/:id/require-tls          same row, to "TLS required": TLS and
 *                                         the password, no client certificate
 *                                         (managedDb.requireTls; Postgres and
 *                                         MariaDB only), once the TLS check
 *                                         shows the app's connections use TLS
 *   POST /logins/:id/tls-check            that check, from the engine
 *                                         (managedDb.measureLoginTls)
 *   POST /logins/:id/revert-tls           back to password (managedDb.revertTls)
 */
serversRouter.get('/logins/password-only', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const { passwordOnlyLogins, tlsOnlyLogins, certProblems } = await import('../services/managedDbPasswordOnly.js');
  const { readServerFile } = await import('../services/dbCerts.js');
  const { isStrictPgHba } = await import('../services/managedDbTls.js');
  const hba = readServerFile('postgres', 'pg_hba.conf');
  res.json({
    logins: passwordOnlyLogins(),
    tls_logins: tlsOnlyLogins(),
    cert_problems: certProblems(),
    postgres_strict: hba == null ? null : isStrictPgHba(hba),
  });
});

// It cuts off the app's new connections at once (and, for Mongo, removes the
// password), so it takes a dashboard session, a fresh sign-in (step-up) and
// an explicit { "confirm": true } in the body.

// The login-level changes take an interactive dashboard session: no user API
// key, MCP key, OAuth token or agent, because requireStepUp lets a
// platform-admin API key through without a step-up, and a leaked key must not
// be able to take an app's database access away (or loosen it). The same
// check as configArchiveGuard.requireArchiveSession.
function requireSessionOnly(req, _res, next) {
  if (req.auth_kind !== 'session') {
    return next(new AppError('A database login\'s TLS level is changed only from a signed-in dashboard session, not with an API key, MCP key or agent.', 403, 'SESSION_REQUIRED'));
  }
  next();
}

async function catalogCaEnv(app) {
  if (!app?.catalog_slug) return null;
  const { findEntry } = await import('../services/catalogService.js');
  return findEntry(app.catalog_slug)?.needs?.tls_ca_env || null;
}
serversRouter.post('/logins/:id/require-certificate', requireAuth, requirePlatformAdmin, requireSessionOnly, requireStepUp('security_settings'), async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) throw new AppError('Unknown managed database', 404, 'NOT_FOUND');
  if (req.body?.confirm !== true) {
    throw new AppError('Send {"confirm": true}: requiring the certificate refuses the app\'s new connections until it is redeployed with it', 400, 'CONFIRMATION_REQUIRED');
  }
  const svc = await engineModule();
  let result;
  try {
    result = await svc.requireCertificate(id);
  } catch (err) {
    rethrowEngineError(err);
  }
  if (!result) throw new AppError('Unknown managed database', 404, 'NOT_FOUND');
  const app = getDb().prepare('SELECT slug FROM apps WHERE id = ?').get(result.app_id);
  logAudit(req.user.id, result.app_id, 'managed-db-require-certificate', { engine: result.engine, logins: result.logins, converted: result.converted });
  res.json({
    ...result,
    app_slug: app?.slug || null,
    note: `Done: ${result.logins.join(' and ')} now need TLS and their own client certificate`
      + (result.engine === 'mongo' ? ' (x509: no password). ' : ', as well as the password. ')
      + `Redeploy or restart ${app?.slug || 'the app'} to mount the certificate and get the TLS connection URL; `
      + 'until then the engine refuses its new connections.',
  });
});

// Phase 2 of "TLS required" (Phase 1 is the deploy handing the app its CA,
// managedDb.secureLogin prepareTls). Same gate as Require certificate, and a
// dashboard session only. It goes ahead only when the engine shows every
// measured connection of the login using TLS; with nothing to measure, only
// with { "confirm_no_connections": true } as well.
const TLS_CHECK_CODES = new Set(['TLS_CHECK_NOT_STARTED', 'TLS_CHECK_RESTARTED', 'TLS_PLAIN_CONNECTIONS', 'TLS_UNCLASSIFIED_CONNECTIONS', 'TLS_NO_CONNECTIONS']);
serversRouter.post('/logins/:id/require-tls', requireAuth, requirePlatformAdmin, requireSessionOnly, requireStepUp('security_settings'), async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) throw new AppError('Unknown managed database', 404, 'NOT_FOUND');
  if (req.body?.confirm !== true) {
    throw new AppError('Send {"confirm": true}: requiring TLS refuses the app\'s new plain-text connections at once', 400, 'CONFIRMATION_REQUIRED');
  }
  const svc = await engineModule();
  let result;
  try {
    result = await svc.requireTls(id, { confirmNoConnections: req.body?.confirm_no_connections === true });
  } catch (err) {
    if (err?.code === 'TLS_LEVEL_UNSUPPORTED') throw new AppError(err.message.replace(/^managedDb: /, ''), 400, 'TLS_LEVEL_UNSUPPORTED');
    if (TLS_CHECK_CODES.has(err?.code)) {
      const e = new AppError(err.message.replace(/^managedDb: /, ''), 409, err.code);
      e.publicDetails = { check: err.check || null };
      throw e;
    }
    rethrowEngineError(err);
  }
  if (!result) throw new AppError('Unknown managed database', 404, 'NOT_FOUND');
  const app = getDb().prepare('SELECT slug, catalog_slug FROM apps WHERE id = ?').get(result.app_id);
  logAudit(req.user.id, result.app_id, 'managed-db-require-tls', {
    engine: result.engine, logins: result.logins, converted: result.converted, level: result.level,
    confirm_no_connections: req.body?.confirm_no_connections === true,
    check: result.check ? { method: result.check.method, connections: result.check.connections, tls: result.check.tls, plain: result.check.plain } : null,
  });
  const caEnv = await catalogCaEnv(app);
  res.json({
    ...result,
    app_slug: app?.slug || null,
    tls_ca_env: caEnv,
    note: result.level === 'certificate'
      ? `Nothing changed: ${result.logins.join(' and ')} already require TLS and their own client certificate, which is stronger.`
      : `Done: ${result.logins.join(' and ')} now need TLS and the password (no client certificate). `
        + 'The engine refuses their connections without TLS from now on. Revert to password undoes it.',
  });
});

/**
 * Whether the row's logins connect over TLS, from the engine
 * (managedDb.measureLoginTls). Postgres: current connections. MariaDB: the
 * connections since the check started; { "reset": true } starts it again.
 */
// A reset changes engine state (MariaDB userstat server-wide, a new baseline), so
// it takes the same gate as Require TLS; the read-only measurement does not.
const tlsResetStepUp = requireStepUp('security_settings');
function gateTlsReset(req, res, next) {
  if (req.body?.reset !== true) return next();
  requireSessionOnly(req, res, (err) => (err ? next(err) : tlsResetStepUp(req, res, next)));
}

serversRouter.post('/logins/:id/tls-check', requireAuth, requirePlatformAdmin, gateTlsReset, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) throw new AppError('Unknown managed database', 404, 'NOT_FOUND');
  const svc = await engineModule();
  const reset = req.body?.reset === true;
  let check;
  try {
    check = await svc.measureLoginTls(id, { reset });
    if (reset) logAudit(req.user.id, check?.app_id ?? null, 'managed-db-tls-check-reset', { id, ip: req.ip });
  } catch (err) {
    if (err?.code === 'TLS_LEVEL_UNSUPPORTED') throw new AppError(err.message.replace(/^managedDb: /, ''), 400, 'TLS_LEVEL_UNSUPPORTED');
    rethrowEngineError(err);
  }
  if (!check) throw new AppError('Unknown managed database', 404, 'NOT_FOUND');
  const { requireTlsRefusal } = await import('../services/managedDbTlsCheck.js');
  const refusal = requireTlsRefusal(check, { confirmNoConnections: true });
  res.json({ ...check, ready: !refusal && check.connections > 0, blocked: refusal ? { code: refusal.code, message: refusal.message } : null });
});

// The only way back from Require TLS (tls_required is otherwise sticky). It
// loosens the engine, so the same gate as converting: platform admin, a
// dashboard session, step-up, { "confirm": true }, audited.
serversRouter.post('/logins/:id/revert-tls', requireAuth, requirePlatformAdmin, requireSessionOnly, requireStepUp('security_settings'), async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) throw new AppError('Unknown managed database', 404, 'NOT_FOUND');
  if (req.body?.confirm !== true) {
    throw new AppError('Send {"confirm": true}: reverting lets the login sign in with its password alone, without TLS, again', 400, 'CONFIRMATION_REQUIRED');
  }
  const svc = await engineModule();
  let result;
  try {
    result = await svc.revertTls(id);
  } catch (err) {
    if (err?.code === 'TLS_LEVEL_UNSUPPORTED') throw new AppError(err.message.replace(/^managedDb: /, ''), 400, 'TLS_LEVEL_UNSUPPORTED');
    rethrowEngineError(err);
  }
  if (!result) throw new AppError('Unknown managed database', 404, 'NOT_FOUND');
  logAudit(req.user.id, result.app_id, 'managed-db-revert-tls', { engine: result.engine, logins: result.logins, reverted: result.reverted });
  res.json({
    ...result,
    note: result.reverted
      ? `Done: ${result.logins.join(' and ')} sign in with the password again, TLS optional. The app keeps working without a redeploy.`
      : `Nothing changed: ${result.logins.join(' and ')} did not require TLS.`,
  });
});

serversRouter.get('/servers', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const svc = await engineModule();

  let servers;
  try {
    servers = await svc.serverStatus();
  } catch (err) {
    rethrowEngineError(err);
  }

  res.json({ servers });
});

/**
 * MongoDB under APPCRANE_FIPS (services/fipsMongo.js).
 *
 *   GET  /mongo-fips                 any signed-in user: can a NEW Mongo
 *                                    database be created now, and if not, what
 *                                    is missing (the provisioning dialog)
 *   GET  /mongo-enterprise           platform admin: the Enterprise set-up
 *   PUT  /mongo-enterprise           platform admin, dashboard session,
 *                                    step-up: { image?, acknowledge?,
 *                                    reference?, withdraw? }; a new image is
 *                                    pulled and measured before it is stored
 *   POST /mongo-enterprise/convert   same gate, { confirm: true }: restart the
 *                                    shared server on Enterprise in FIPS mode
 *
 * The licence acknowledgement is a person's statement, so no API key, MCP key
 * or agent can give it (requireStepUp lets a platform-admin API key through).
 */
function requireMongoEnterpriseSession(req, _res, next) {
  if (req.auth_kind !== 'session') {
    return next(new AppError('The MongoDB Enterprise setting is changed only from a signed-in dashboard session, not with an API key, MCP key or agent: it records a person\'s licence confirmation.', 403, 'SESSION_REQUIRED'));
  }
  next();
}

serversRouter.get('/mongo-fips', requireAuth, async (_req, res) => {
  const fipsMongo = await import('../services/fipsMongo.js');
  res.json(fipsMongo.provisionView());
});

serversRouter.get('/mongo-enterprise', requireAuth, requirePlatformAdmin, async (_req, res) => {
  const fipsMongo = await import('../services/fipsMongo.js');
  res.json(fipsMongo.enterpriseView());
});

serversRouter.put('/mongo-enterprise', requireAuth, requirePlatformAdmin, requireMongoEnterpriseSession, requireStepUp('security_settings'), async (req, res) => {
  const fipsMongo = await import('../services/fipsMongo.js');
  res.json(await fipsMongo.updateEnterpriseSetting(req.body, req.user));
});

serversRouter.post('/mongo-enterprise/convert', requireAuth, requirePlatformAdmin, requireMongoEnterpriseSession, requireStepUp('security_settings'), async (req, res) => {
  const svc = await engineModule();
  const fipsMongo = await import('../services/fipsMongo.js');
  try {
    await svc.convertMongoServer(req.user, { confirm: req.body?.confirm === true });
  } catch (err) {
    rethrowEngineError(err);
  }
  res.json({ ...fipsMongo.enterpriseView(), message: 'The managed MongoDB server now runs MongoDB Enterprise in FIPS mode on its existing data.' });
});

export default router;
