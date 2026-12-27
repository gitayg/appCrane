import { execFileSync } from 'child_process';
import { assertNoRestoreInProgress } from './managedDbRestoreGuard.js';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, unlinkSync, symlinkSync, cpSync, writeFileSync, readlinkSync, lstatSync, chmodSync } from 'fs';
import { join, resolve, basename } from 'path';
import { isGitMetadataName } from '../utils/safeExtract.js';
import net from 'net';
import { getDb } from '../db.js';
import { identitySecretFor } from './identitySignature.js';
import { decrypt } from './encryption.js';
import { isSecretRef, resolveStoredEnv } from './secretRefs.js';
import { isExternalRef } from './externalSecrets/refs.js';
import log from '../utils/logger.js';
import { usesLocalRepo } from './managedRepo.js';
import { scrubToken } from './githubGitAuth.js';
import { AppError } from '../utils/errors.js';
import { pickUpAppIcon } from './appIcon.js';
import { getIngressForApp } from './tcpIngress.js';
import { ensureCodebaseContext } from './appstudio/contextBuilder.js';
import { findEntry } from './catalogService.js';
import {
  credentialsFor, secureLogin as defaultSecureLogin, tlsUrl, listForApp,
  certMountIfEnforced as defaultCertMountIfEnforced,
  ensureAppLogin as defaultEnsureAppLogin, ensurePgExtensions as defaultEnsurePgExtensions,
  sandboxPeerAccess as defaultSandboxPeerAccess,
} from './managedDb.js';
import { APP_LOGIN_ENGINES } from './managedDbAppLogin.js';
import { CLIENT_MOUNT_PATH } from './dbCerts.js';
import { recordCertProblem } from './managedDbPasswordOnly.js';
import { parseManifestDatabase, ensureManifestDatabase } from './manifestDatabase.js';
import { parseAccessRules, storeManifestRules, stageManifestRules, revertStagedManifestRules } from './accessRules.js';
import { parseAppMcp, storeManifestMcp } from './appMcp/manifest.js';
import { checkDeclaredAtDeploy } from './appMcp/toolPins.js';
import { managedDbScopeFor, SANDBOX_TENANT } from './sandboxDb.js';
import { parseContainerCommand, parseVolumePaths, resolveVolumeMounts, declaredVolumePathsFor } from './containerRuntimeSpec.js';
import { resolveHealthProbe, isHealthPath } from './healthProbeTarget.js';
import { fetchAppProbe } from './appProbeFetch.js';
import { imagesToKeep } from './imageRetention.js';
import { assertNoOutsideLinks, regularFileInside } from '../utils/paths.js';
import { admitContainer, REFUSED_CODE } from './memoryAdmission.js';
import { recordDeployEvent, recordRollbackEvent } from './eventStore.js';
import { createDeployLog } from './deployLog.js';
import { probeBackoffMs } from './probeBackoff.js';
import { cloneGitRelease, readReleaseCommit } from './gitDeployClone.js';

// ---------------------------------------------------------------------------
// Managed database credentials -> container environment
// ---------------------------------------------------------------------------
//
// 54 of the 64 catalogue entries need an external SQL database, and they do NOT
// agree on what to call it: BookStack reads DB_HOST/DB_USERNAME/DB_PASSWORD/
// DB_DATABASE, Baserow reads DATABASE_HOST/DATABASE_USER/..., Outline reads a
// single DATABASE_URL, Tryton reads DB_HOSTNAME and gets its database name from
// somewhere else entirely. The manifest records each entry's own spelling in
// `needs.env` / `needs.url_env`, so injection is a lookup, not a convention.
//
// The link from an app row back to its manifest entry is `apps.catalog_slug`,
// written at install time. Matching on github_url or image_ref instead was
// rejected: a user can edit either after creation, and a wrong match sets
// ANOTHER app's variable names.
//
// A custom app has no catalogue entry, so it declares the same `needs` shape in
// deployhub.json's `database` block instead (services/manifestDatabase.js). The
// catalogue entry wins when both exist: it is curated for that image, and the
// manifest of an installed catalogue app is not the app author's to change.
//
// The catalogue path never provisions: a deploy path that quietly creates
// infrastructure is a surprise there, and provisioning is an explicit action.
// A manifest `database` block IS that explicit action — the author asked for a
// database in the file they deploy — so the deploy provisions it (deployApp).

/**
 * Connection URL for a managed database, in the `scheme://user:pass@host:port/db`
 * form the url_env entries expect.
 *
 * THE PASSWORD IS PERCENT-ENCODED HERE rather than reused from
 * managedDb.connectionFor()'s `url`. Today's generated passwords are base64url
 * and need no escaping, but SAFE_PASSWORD also admits operator-supplied and
 * migrated values, and one '@' or '/' in a password turns a connection string
 * into a different host with no error anywhere — the app just cannot connect.
 * Encoding costs nothing and removes the failure mode.
 */
export function managedDbUrl(creds) {
  // A login that must present its client certificate gets the TLS parameters
  // in its URL (managedDb.tlsUrl names them per engine). Same percent-encoding
  // of the credential as below.
  if (creds.tls) return tlsUrl(creds, creds.tls);
  const scheme = String(creds.url || '').split('://')[0]
    || (creds.engine === 'mariadb' ? 'mysql' : 'postgresql');
  const auth = `${encodeURIComponent(creds.username)}:${encodeURIComponent(creds.password)}`;
  return `${scheme}://${auth}@${creds.host}:${creds.port}/${creds.database}`;
}

/**
 * Map one catalogue entry's `needs` block onto real credentials, producing the
 * env vars THAT ENTRY'S IMAGE reads. Pure: no database, no docker, no logging.
 *
 * An entry may declare discrete fields, a single URL variable, or both (Metabase
 * and Baserow declare both, and upstream reads whichever is set). A field mapped
 * to null is skipped rather than injected empty — Tryton declares `name: null`
 * because its server does not read the database name from the environment at
 * all, and setting a blank DB_NAME there would be inventing a variable upstream
 * never asked for.
 */
export function buildManagedDbEnv(needs, creds) {
  if (!needs || !creds) return {};
  const byField = {
    host: creds.host,
    port: creds.port == null ? null : String(creds.port),
    name: creds.database,
    user: creds.username,
    password: creds.password,
  };
  const out = {};
  for (const [field, varName] of Object.entries(needs.env || {})) {
    if (typeof varName !== 'string' || !varName) continue;
    const value = byField[field];
    if (value == null) continue;
    out[varName] = value;
  }
  if (typeof needs.url_env === 'string' && needs.url_env) {
    out[needs.url_env] = managedDbUrl(creds);
  }
  Object.assign(out, tlsFileEnv(needs, creds));
  return out;
}

/**
 * The certificate PATHS (never contents) for a login that requires its client
 * certificate, under names a driver can be pointed at when it ignores URL
 * parameters — mysql2, ioredis and node-postgres given discrete fields all
 * need ssl/tls options built from files (onboarding.md has the snippets).
 *
 *   DB_CA_FILE / DB_CERT_FILE / DB_KEY_FILE   always, for any engine
 *   DB_CERT_KEY_FILE                          certificate + key in one file,
 *                                             the shape Mongo's
 *                                             tlsCertificateKeyFile wants
 *   PGSSLMODE / PGSSLROOTCERT / PGSSLCERT / PGSSLKEY
 *                                             Postgres only, and only when the
 *                                             app's env map already speaks
 *                                             libpq's PG* names — libpq reads
 *                                             these from the environment with
 *                                             no code at all
 *   REDIS_TLS_CA_FILE / REDIS_TLS_CERT_FILE / REDIS_TLS_KEY_FILE
 *                                             Redis only. The same paths as
 *                                             DB_*_FILE for a Redis login
 *                                             (redis-client.*, signed by the
 *                                             instance's own CA), under names
 *                                             that cannot be confused with a
 *                                             Postgres/MariaDB certificate in
 *                                             an app that has both.
 *
 * A "TLS required" login (tls.caOnly: TLS and the password, no client
 * certificate) gets the CA only: DB_CA_FILE, and PGSSLMODE/PGSSLROOTCERT
 * under the same PG* rule. A prepared login (tls.prepared: the image names
 * its CA variable, the engine does not require TLS yet) gets DB_CA_FILE and
 * that variable only.
 *
 * All of these also get the CA path under the variable the catalogue entry
 * names for its image (appCatalog.json needs.tls_ca_env, e.g. BookStack's
 * MYSQL_ATTR_SSL_CA), set only where that was read from the image itself.
 *
 * The rediss:// URL itself carries NO certificate parameters: no Redis URL
 * convention is shared across clients, and a client that does not know a
 * query option either ignores it or refuses the URL (go-redis's ParseURL
 * rejects unknown options), so a query string would break URLs that work
 * today. The client is pointed at the files through these variables.
 */
export function tlsFileEnv(needs, creds) {
  const tls = creds?.tls;
  if (!tls) return {};
  const caEnv = typeof needs?.tls_ca_env === 'string' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(needs.tls_ca_env) ? needs.tls_ca_env : null;
  const speaksPgNames = creds.engine === 'postgres'
    && Object.values(needs?.env || {}).some((v) => typeof v === 'string' && v.startsWith('PG'));
  if (tls.caOnly) {
    return {
      DB_CA_FILE: tls.ca,
      ...(speaksPgNames && !tls.prepared ? { PGSSLMODE: 'verify-full', PGSSLROOTCERT: tls.ca } : {}),
      ...(caEnv ? { [caEnv]: tls.ca } : {}),
    };
  }
  const out = {
    DB_CA_FILE: tls.ca,
    DB_CERT_FILE: tls.cert,
    DB_KEY_FILE: tls.key,
    DB_CERT_KEY_FILE: tls.pem,
  };
  if (creds.engine === 'redis') {
    Object.assign(out, {
      REDIS_TLS_CA_FILE: tls.ca,
      REDIS_TLS_CERT_FILE: tls.cert,
      REDIS_TLS_KEY_FILE: tls.key,
    });
  }
  if (speaksPgNames) {
    Object.assign(out, {
      PGSSLMODE: 'verify-full',
      PGSSLROOTCERT: tls.ca,
      PGSSLCERT: tls.cert,
      PGSSLKEY: tls.key,
    });
  }
  if (caEnv) out[caEnv] = tls.ca;
  return out;
}

/**
 * The URL and certificate PATHS of a second login a container holds — the
 * scope's `_app` login (prefix APP) or, in production only, the sandbox
 * database's owner login (prefix SANDBOX). Pure. The URL carries the TLS
 * parameters (managedDb.tlsUrl); the <PREFIX>_DB_*_FILE paths are for drivers
 * that ignore URL parameters (mysql2), named apart from the owner login's
 * DB_*_FILE so the two can never be confused or overwrite each other.
 */
export function buildSecondLoginEnv(urlEnv, creds, prefix) {
  if (!urlEnv || !creds) return {};
  const out = { [urlEnv]: managedDbUrl(creds) };
  if (creds.tls) {
    out[`${prefix}_DB_CA_FILE`] = creds.tls.ca;
    out[`${prefix}_DB_CERT_FILE`] = creds.tls.cert;
    out[`${prefix}_DB_KEY_FILE`] = creds.tls.key;
  }
  return out;
}

/** Same precedence as applyManagedDbEnv: a variable the app set itself wins. */
function applySecondLoginEnv(runtimeEnvVars, claimedKeys, env, result) {
  const claimed = new Set(claimedKeys);
  for (const [key, value] of Object.entries(env)) {
    if (claimed.has(key) || Object.prototype.hasOwnProperty.call(runtimeEnvVars, key)) { result.deferred.push(key); continue; }
    runtimeEnvVars[key] = value;
    result.injected.push(key);
  }
}

/**
 * Inject an app's managed-database credentials into a runtime env map, under the
 * variable names its catalogue entry declares — or, when it has no catalogue
 * `needs`, the names its validated deployhub.json `database` block declares
 * (`manifestNeeds`, from parseManifestDatabase).
 *
 * PRECEDENCE — the app's OWN env var always wins. Someone who set DB_HOST by
 * hand is pointing the app at a database they chose, very possibly one holding
 * their data; silently overriding it would repoint a live app at an empty
 * managed database and look like data loss. `claimedKeys` extends that to vars
 * the user set but which failed to decrypt: the key is still theirs, and filling
 * the gap with a managed credential would substitute a different database for
 * the one they configured.
 *
 * Mutates `runtimeEnvVars`. Returns key NAMES only — the caller logs this, and
 * a password must never reach a log line.
 */
export function resolveManagedDbNeeds(app, manifestNeeds = null) {
  const catalogSlug = app?.catalog_slug;
  if (catalogSlug) {
    const entry = findEntry(catalogSlug);
    if (entry?.needs?.engine) {
      return { needs: entry.needs, source: 'catalogue', manifestIgnored: Boolean(manifestNeeds), reason: null };
    }
    if (!manifestNeeds) {
      return {
        needs: null, source: null, manifestIgnored: false,
        reason: entry ? `catalogue entry '${catalogSlug}' needs no database` : `no catalogue entry '${catalogSlug}'`,
      };
    }
  }
  if (manifestNeeds) return { needs: manifestNeeds, source: 'manifest', manifestIgnored: false, reason: null };
  return { needs: null, source: null, manifestIgnored: false, reason: 'app was not installed from the catalogue' };
}

export function applyManagedDbEnv(app, runtimeEnvVars, claimedKeys = [], manifestNeeds = null, scope = null) {
  const result = { engine: null, injected: [], deferred: [], reason: null, source: null, manifestIgnored: false };

  const resolved = resolveManagedDbNeeds(app, manifestNeeds);
  result.source = resolved.source;
  result.manifestIgnored = resolved.manifestIgnored;
  if (!resolved.needs) { result.reason = resolved.reason; return result; }
  const needs = resolved.needs;
  result.engine = needs.engine;

  // No provisioned database (never provisioned, or an engine managedDb does not
  // support — several entries name mongo, which it does not). Inject nothing and
  // let the app fail exactly the way it does today.
  let creds = null;
  // `scope` is which of the app's databases this container gets: the shared
  // one by default, the sandbox's own under "Separate sandbox database". It
  // NEVER falls back from the sandbox scope to the shared one — a sandbox that
  // silently landed on production's data is the failure the setting exists to
  // prevent, so a missing sandbox database injects nothing instead.
  const dbScope = scope || { appId: app.id, tenant: null };
  try { creds = credentialsFor(dbScope, needs.engine); }
  catch (_) { creds = null; }
  if (!creds) {
    result.reason = dbScope.tenant
      ? `no provisioned ${needs.engine} sandbox database for this app`
      : `no provisioned ${needs.engine} database for this app`;
    return result;
  }

  const claimed = new Set([...Object.keys(runtimeEnvVars), ...claimedKeys]);
  for (const [key, value] of Object.entries(buildManagedDbEnv(needs, creds))) {
    if (claimed.has(key)) { result.deferred.push(key); continue; }
    runtimeEnvVars[key] = value;
    result.injected.push(key);
  }
  return result;
}

/**
 * A database provisioned through the API for an app that declares no
 * database (no catalogue `needs`, no deployhub.json block): AppCrane injects
 * no credential for it, the app carries its own URL. When the row is
 * certificate-required the container still has to HAVE the files.
 *
 * This never changes the login (managedDb.certMountIfEnforced is read only):
 * a deploy or restart must not newly GRANT the cert group, add a REQUIRE or
 * recreate a Redis instance under an app whose own URL may not send a
 * certificate. It mounts the login's directory (read-only, this container
 * only) and injects DB_*_FILE only when the engine ALREADY enforces it, and
 * says in the deploy log, and on the platform admin's card, when
 *   - the engine does not enforce it (the password alone still works), or
 *   - it does, but none of the app's own variables names a file under the
 *     mount, so its URL cannot send the certificate.
 * A failed check fails the deploy or restart before the running container
 * is touched. One login name per scope, so one directory serves all its
 * engines.
 */
async function mountUndeclaredCertLogins(app, env, scope, runtimeEnvVars, claimedKeys, { certMountIfEnforced, image, appendLog }) {
  const tenant = scope.tenant || '';
  const rows = listForApp(app.id)
    .filter((r) => (r.tenant || '') === tenant && r.client_cert_required === 1)
    .sort((a, b) => (a.engine === 'redis') - (b.engine === 'redis'));
  const sendsCert = Object.values(runtimeEnvVars).some((v) => typeof v === 'string' && v.includes(`${CLIENT_MOUNT_PATH}/`));
  let mounts = [];
  let tls = null;
  for (const row of rows) {
    let got;
    try {
      got = await certMountIfEnforced(scope, row.engine, { image });
    } catch (e) {
      throw new Error(`Checking the managed ${row.engine} database login's certificate requirement failed: ${e.message}`);
    }
    if (!got.required) continue;
    for (const w of got.keyWarnings || []) appendLog(`WARNING: managed ${row.engine} database: ${w}`);
    if (!got.enforced) {
      recordCertProblem(row, 'not_enforced', { env });
      appendLog(`WARNING: managed ${row.engine} database ${row.db_name}: AppCrane's record says the login ${row.db_user} requires a client certificate, `
        + 'but the database engine does not enforce it, so the password alone still works. This deploy left the login unchanged and mounted no certificate. '
        + 'A platform admin can convert it under Managed databases, Require certificate, after setting this app up to send the certificate.');
      continue;
    }
    for (const m of got.mounts || []) {
      if (!mounts.some((x) => x.container === m.container)) mounts.push(m);
    }
    const need = row.engine === 'postgres'
      ? `sslmode=verify-full&sslrootcert=${got.tls.ca}&sslcert=${got.tls.cert}&sslkey=${got.tls.key}`
      : `TLS with ${got.tls.ca}, ${got.tls.cert} and ${got.tls.key} (DB_CA_FILE, DB_CERT_FILE, DB_KEY_FILE)`;
    if (!tls) {
      tls = got.tls;
      const claimed = new Set([...Object.keys(runtimeEnvVars), ...claimedKeys]);
      for (const [k, v] of Object.entries(tlsFileEnv(null, { engine: row.engine, tls }))) {
        if (!claimed.has(k)) runtimeEnvVars[k] = v;
      }
      appendLog(`Managed ${row.engine} database ${row.db_name}: its login requires TLS and its client certificate. `
        + `The certificate is mounted read-only at ${mounts[0]?.container || '(none)'}; this app sets its own connection URL, which needs ${need}.`);
    }
    if (sendsCert) {
      recordCertProblem(row, null);
    } else {
      recordCertProblem(row, 'not_sent', { env });
      appendLog(`WARNING: managed ${row.engine} database ${row.db_name}: certificate required but the app is not configured to send it. `
        + `None of this app's environment variables names a file under ${CLIENT_MOUNT_PATH}/, so its own connection URL carries no client certificate `
        + `and the database refuses the login ${row.db_user}. Add ${need} to the app's connection URL (or its own TLS settings), then restart it.`);
    }
  }
  return { mounts, tls };
}

/**
 * Resolve, provision when needed, and inject the managed database for ONE
 * environment's container. The deploy and the restart both come through here,
 * so the two cannot disagree about which database a sandbox container gets.
 *
 * Which database: managedDbScopeFor() — production always gets the app's
 * shared database; sandbox gets its own only while "Separate sandbox database"
 * is on (services/sandboxDb.js).
 *
 * When it is provisioned:
 *   - a deployhub.json `database` block: on deploy (the author asked for it in
 *     the file they deploy), never on restart — unchanged from before.
 *   - the separate sandbox database: on a sandbox deploy AND a sandbox restart.
 *     Turning the setting on is the explicit request, and the UI promises it
 *     takes effect on the next deploy or restart; a restart that injected
 *     nothing would strip the sandbox of a database it was just promised.
 *     Catalogue apps included, for the same reason.
 * A provisioning failure throws: starting a sandbox with no database, or with
 * production's, is worse than a failed deploy.
 */
function stickyCertRequired(scope, engine) {
  try { return Boolean(credentialsFor(scope, engine)?.tls); } catch (_) { return false; }
}

export async function injectManagedDbForEnv({
  app, env, runtimeEnvVars, claimedKeys = [], manifestNeeds = null,
  appendLog = () => {}, isRestart = false, provision,
  image = null, secureLogin = defaultSecureLogin, certMountIfEnforced = defaultCertMountIfEnforced,
  // Test seams for the deployhub.json extras (app_login, extensions,
  // sandbox_url_env); production never passes them.
  ensureAppLogin = defaultEnsureAppLogin, ensurePgExtensions = defaultEnsurePgExtensions,
  sandboxPeerAccess = defaultSandboxPeerAccess,
}) {
  const resolved = resolveManagedDbNeeds(app, manifestNeeds);
  // A database the app's own deployhub.json declares is ALWAYS separate in
  // sandbox, whatever separate_sandbox_db says. Sandbox code is deployable by
  // members who may not deploy production (deploy.production is off for the
  // 'user' tier), so handing sandbox the shared database meant any of them
  // could ship a few lines that read or rewrite production's data. The
  // setting keeps its meaning for catalogue apps, whose code members do not
  // write.
  const scope = env === 'sandbox' && resolved.source === 'manifest'
    ? { appId: app.id, tenant: SANDBOX_TENANT }
    : managedDbScopeFor(getDb(), app, env);
  const separateSandbox = Boolean(scope.tenant);
  if (resolved.needs && (separateSandbox || (resolved.source === 'manifest' && !isRestart))) {
    await ensureManifestDatabase(app, resolved.needs, {
      appendLog,
      scope,
      ...(provision ? { provision } : {}),
    });
  }
  // TLS, the client certificate and the per-login limits — on EVERY deploy
  // and restart, which is what converts a deployhub.json login provisioned
  // before this existed, and what carries a changed platform limit to every
  // existing login.
  //
  // certRequired follows the SOURCE: a database the app's own deployhub.json
  // declares (production and its always-separate sandbox scope) must use TLS
  // and that app's own certificate. A catalogue app's third-party image often
  // cannot be configured for database TLS, so its login only gets the limits,
  // UNLESS its row is already certificate-required (a platform admin's
  // Require certificate): secureLogin() keeps that sticky, returns the mount,
  // and applyManagedDbEnv() below injects the TLS URL and DB_*_FILE paths.
  //
  // Fail closed for a manifest login: a deploy whose certificate step failed
  // must not start the app as though it had one. A catalogue login's limits
  // are best-effort — a database server that is briefly down must not take a
  // catalogue app's restart down with it, when nothing about its credential
  // changed.
  let mounts = [];
  let tls = null;
  if (resolved.needs) {
    const certRequired = resolved.source === 'manifest';
    try {
      const prepareTls = !certRequired && Boolean(resolved.needs.tls_ca_env);
      const secured = await secureLogin(scope, resolved.needs.engine, { certRequired, prepareTls, image });
      mounts = secured.mounts || [];
      tls = secured.tls || null;
      for (const w of secured.keyWarnings || []) appendLog(`WARNING: managed ${resolved.needs.engine} database: ${w}`);
      if (secured.applied && secured.certRequired) {
        appendLog(`Managed ${resolved.needs.engine} database: TLS and this app's own client certificate are required; mounted read-only at ${mounts[0]?.container || '(none)'}`);
      } else if (secured.applied && secured.tlsRequired) {
        const caEnv = resolved.needs.tls_ca_env;
        appendLog(`Managed ${resolved.needs.engine} database: TLS and the password are required (no client certificate); the CA is mounted read-only at ${mounts[0]?.container || '(none)'}`
          + (caEnv ? ` and its path is in ${caEnv} and DB_CA_FILE` : '; its path is in DB_CA_FILE. This app\'s catalogue entry names no CA variable for its image, so the image may not use TLS and its connections may be refused'));
      } else if (secured.applied && secured.tlsPrepared) {
        appendLog(`Managed ${resolved.needs.engine} database: TLS prepared. The CA is mounted read-only at ${mounts[0]?.container || '(none)'} and its path is in ${resolved.needs.tls_ca_env} and DB_CA_FILE; the engine still accepts the password without TLS until a platform admin requires it`);
      }
    } catch (e) {
      // A catalogue login a platform admin converted (Require certificate) is
      // sticky like a manifest one: without its mount the URL injected below
      // names files that are not there, so fail closed for it too.
      if (certRequired || stickyCertRequired(scope, resolved.needs.engine)) {
        throw new Error(`Securing the managed ${resolved.needs.engine} database login failed: ${e.message}`);
      }
      appendLog(`Managed ${resolved.needs.engine} database: could not apply the per-login limits this time (${e.message}); the login works as before.`);
    }
  } else {
    ({ mounts, tls } = await mountUndeclaredCertLogins(app, env, scope, runtimeEnvVars, claimedKeys, { certMountIfEnforced, image, appendLog }));
  }
  // Snapshot before ANY managed injection: precedence for the second logins
  // below is "the app set it", not "the owner-login step just set it".
  const ownKeys = [...Object.keys(runtimeEnvVars), ...claimedKeys];
  const mdbEnv = applyManagedDbEnv(app, runtimeEnvVars, claimedKeys, manifestNeeds, scope);
  // "Prepare TLS": the CA path under the image's own variable and DB_CA_FILE,
  // with the same precedence (the app's own value wins). The login's URL and
  // other variables stay as they are: the engine does not require TLS yet.
  if (tls?.prepared && mdbEnv.engine) {
    for (const [k, v] of Object.entries(tlsFileEnv(resolved.needs, { engine: resolved.needs.engine, tls }))) {
      if (ownKeys.includes(k)) { mdbEnv.deferred.push(k); continue; }
      runtimeEnvVars[k] = v;
      mdbEnv.injected.push(k);
    }
  }

  // deployhub.json extras. Manifest databases only (validated there), and
  // fail closed like the certificate step: a deploy that was told to hand the
  // app a DML-only login, or production a route into sandbox, must not start
  // without it.
  if (resolved.source === 'manifest' && resolved.needs) {
    const needs = resolved.needs;
    const engine = needs.engine;
    const extra = {};
    try {
      // 1. The scope's own `_app` login: this stage's database, never the
      //    other stage's. enabled:false disables one that was opted out of.
      if (APP_LOGIN_ENGINES.includes(engine)) {
        const appLogin = await ensureAppLogin(scope, engine, { enabled: Boolean(needs.app_url_env), image });
        if (appLogin) {
          mounts = [...mounts, ...appLogin.mounts];
          for (const w of appLogin.keyWarnings || []) appendLog(`WARNING: managed ${engine} database (DML-only login): ${w}`);
          Object.assign(extra, buildSecondLoginEnv(needs.app_url_env, appLogin.creds, 'APP'));
          appendLog(`Managed ${engine} database: DML-only login ${appLogin.creds.username} (no CREATE/ALTER/DROP) injected as ${needs.app_url_env}`);
        }
      }
      // 2. Extensions AppCrane installs as the superuser (after the app
      //    login, whose name the pg_stat_statements filter includes).
      if (engine === 'postgres') {
        const ext = await ensurePgExtensions(scope, { extensions: needs.extensions || [] });
        if (ext.installed?.includes('pg_stat_statements')) {
          appendLog(ext.preloaded
            ? 'Managed postgres database: pg_stat_statements is on — SELECT * FROM appcrane_stats.app_stat_statements() shows this database\'s own statements.'
            : 'Managed postgres database: pg_stat_statements is installed, but the platform has not loaded it yet '
              + '(a platform admin turns it on under Managed databases → Database limits; that recreates the shared Postgres once). '
              + 'Until then appcrane_stats.app_stat_statements() errors.');
        }
      }
      // 3. PRODUCTION ONLY: the sandbox database's URL, for pushing a masked
      //    copy down. The sandbox branch of this function never reaches here
      //    with a production credential: it only ever sees `scope`, which for
      //    sandbox is the sandbox's own.
      if (env === 'production' && needs.sandbox_url_env) {
        const sandboxScope = { appId: app.id, tenant: SANDBOX_TENANT };
        if (!isRestart) {
          await ensureManifestDatabase(app, needs, {
            appendLog, scope: sandboxScope, forSandboxUrlEnv: needs.sandbox_url_env, ...(provision ? { provision } : {}),
          });
        }
        const peer = await sandboxPeerAccess(app.id, engine, { image });
        if (peer) {
          mounts = [...mounts, ...peer.mounts];
          for (const w of peer.keyWarnings || []) appendLog(`WARNING: managed ${engine} database (sandbox URL copy): ${w}`);
          Object.assign(extra, buildSecondLoginEnv(needs.sandbox_url_env, peer.creds, 'SANDBOX'));
          appendLog(`Managed ${engine} database: the sandbox database's URL is injected into production as ${needs.sandbox_url_env} (sandbox never receives production's)`);
        } else {
          appendLog(`Managed ${engine} database: no sandbox database yet, so ${needs.sandbox_url_env} was not injected.`);
        }
      }
    } catch (e) {
      throw new Error(`Setting up the deployhub.json database options failed: ${e.message}`);
    }
    applySecondLoginEnv(runtimeEnvVars, ownKeys, extra, mdbEnv);
  }
  return { ...mdbEnv, separateSandbox, manifestIgnored: resolved.manifestIgnored, mounts, tls };
}

// Prune old release checkouts under <appDir>/releases, keeping the newest
// `keep` plus the currently-live release (the `current` symlink target), which
// is NEVER deleted even if it isn't among the newest. Release dir names are
// timestamp-prefixed, so lexicographic sort == chronological. Best-effort:
// individual rm failures are swallowed so one undeletable dir can't abort a
// deploy. Runs at the start of every deploy AND in the failure handler, not
// just on success — a repeatedly-failing app used to accumulate half-cloned
// `<ts>-git` dirs until the disk filled (ENOSPC on mkdir).
function pruneOldReleases(releasesDir, appDir, keep = 5, appendLog = () => {}) {
  let liveBase = null;
  try {
    const link = join(appDir, 'current');
    if (existsSync(link)) liveBase = basename(readlinkSync(link));
  } catch (_) { /* no/broken symlink — nothing to protect */ }

  let entries;
  try { entries = readdirSync(releasesDir); } catch (_) { return; }
  const sorted = entries.sort().reverse(); // newest-first
  let kept = 0;
  for (const dir of sorted) {
    if (dir === liveBase) continue;   // never delete the live release
    kept++;
    if (kept <= keep) continue;       // keep the newest `keep` non-live dirs
    try {
      rmSync(join(releasesDir, dir), { recursive: true, force: true });
      appendLog(`Pruned old release: ${dir}`);
    } catch (_) { /* best-effort */ }
  }
}

// v2.7.31: a deploy that hasn't moved past these states in this long is
// treated as orphaned (process died mid-build without the boot sweep, or a
// build hung past any plausible duration) — so it can be reclaimed instead of
// blocking deploys forever. Real builds finish in well under a minute or two.
const STALE_DEPLOY_SECONDS = 30 * 60;

/**
 * v2.7.31: deploy concurrency guard. Refuses a new deploy when one is already
 * in flight for the same app+env. Without this, a slow/hung build plus repeated
 * triggers (rapid "Redeploy" clicks, an MCP/agent loop) spawned unbounded
 * concurrent `docker build`s that starved each other and never finished —
 * leaving a pile of stuck `building` rows (deploy storm).
 *
 * Stale in-flight rows (older than STALE_DEPLOY_SECONDS) are reclaimed —
 * marked failed — and do NOT block, so a genuinely-stuck build can't wedge an
 * app's deploys permanently. Call BEFORE inserting the new deployment row.
 *
 * Throws AppError(409, DEPLOY_IN_PROGRESS) when a fresh deploy is in flight.
 */
export function assertNoInflightDeploy(db, appId, env, slug) {
  const rows = db.prepare(`
    SELECT id, (strftime('%s','now') - strftime('%s', started_at)) AS age_s
    FROM deployments
    WHERE app_id = ? AND env = ? AND status IN ('pending','building','deploying')
  `).all(appId, env);
  if (rows.length === 0) return;

  const newest = rows.reduce((a, b) => (a.id > b.id ? a : b));
  if (newest.age_s == null || newest.age_s < STALE_DEPLOY_SECONDS) {
    throw new AppError(
      `A deploy is already in progress for ${slug}/${env} (#${newest.id}). ` +
      `Wait for it to finish before starting another.`,
      409, 'DEPLOY_IN_PROGRESS'
    );
  }

  // All in-flight rows are stale → reclaim them so the new deploy can proceed.
  const ids = rows.map(r => r.id);
  db.prepare(
    `UPDATE deployments SET status='failed', finished_at=datetime('now'),
       failure_reason = 'Reclaimed: stale in-flight deploy superseded by a newer deploy',
       log = COALESCE(log || char(10), '') || '[Reclaimed: stale in-flight deploy superseded by a newer deploy]'
     WHERE id IN (${ids.map(() => '?').join(',')})`
  ).run(...ids);
  log.warn(`Reclaimed ${ids.length} stale in-flight deploy(s) for ${slug}/${env}: ${ids.join(', ')}`);
}

/**
 * Non-throwing twin of assertNoInflightDeploy's check, for deploy-on-push: the
 * newest in-flight deployment of app+env as { id } when it is fresh (younger
 * than STALE_DEPLOY_SECONDS), else null. Reclaims nothing.
 */
export function freshInflightDeploy(db, appId, env) {
  const rows = db.prepare(`
    SELECT id, (strftime('%s','now') - strftime('%s', started_at)) AS age_s
    FROM deployments
    WHERE app_id = ? AND env = ? AND status IN ('pending','building','deploying')
  `).all(appId, env);
  if (rows.length === 0) return null;
  const newest = rows.reduce((a, b) => (a.id > b.id ? a : b));
  if (newest.age_s == null || newest.age_s < STALE_DEPLOY_SECONDS) return { id: newest.id };
  return null;
}

/**
 * Health-endpoint contract for AppCrane apps:
 *   - Responds 200 within the timeout
 *   - Body is JSON
 *   - Body has both `status` and `version` fields (any non-empty value)
 *
 * Pre-v2.2.11 the deployer only ran a health check when manifest.be.health
 * was explicitly declared; apps without one deployed "successfully" and
 * then sat with no health monitor data forever. Now health is mandatory:
 * if the manifest doesn't say where, we assume `/api/health` and require
 * it to satisfy the contract above.
 *
 * Returns:
 *   { ok: true }                                  on contract met
 *   { ok: false, reason: 'timeout', detail }      no 200 within window
 *   { ok: false, reason: 'not_json', detail }     200 but body wasn't JSON
 *   { ok: false, reason: 'missing_fields', detail } JSON but lacks status/version
 */
// v2.6.15: classify the network-level failure mode that bubbles up from
// undici (Node's fetch implementation). "fetch failed" alone doesn't tell
// you whether to look at your CMD, your listen(), or AppCrane's network —
// `e.cause?.code` does. Map the common codes to a human label so the
// deploy log says "connection refused — process running but port not
// open" instead of "fetch failed".
function classifyFetchError(e) {
  const code = e?.cause?.code || e?.code || '';
  const messageCue = String(e?.cause?.message || e?.message || '');
  switch (code) {
    case 'ECONNREFUSED':
      return { code, label: 'connection refused', hint: 'Process not yet listening on the port, or listening on a different interface than 0.0.0.0' };
    case 'ECONNRESET':
      return { code, label: 'connection reset',   hint: 'Port opened then the server crashed/closed mid-handshake. Check app logs for a panic.' };
    case 'ETIMEDOUT':
    case 'UND_ERR_CONNECT_TIMEOUT':
      return { code: code || 'ETIMEDOUT', label: 'connection timeout', hint: 'Port might be accepting but never responding. Container blocked? Loopback firewalled?' };
    case 'UND_ERR_HEADERS_TIMEOUT':
    case 'UND_ERR_BODY_TIMEOUT':
      return { code, label: 'response timeout', hint: 'Port opened and accepted, but the app never wrote a response. Synchronous CPU-bound work blocking the event loop?' };
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
      return { code, label: 'DNS failure', hint: 'Hostname unresolvable — unusual for a localhost probe; check the URL.' };
    case 'EHOSTUNREACH':
    case 'ENETUNREACH':
      return { code, label: 'host unreachable', hint: 'Routing problem on the AppCrane host itself.' };
    default:
      if (/aborted|signal/i.test(messageCue)) return { code: 'ABORT', label: 'timeout (3s per attempt)', hint: 'Server accepted but never replied within 3s.' };
      return { code: code || 'UNKNOWN', label: e?.message || 'fetch failed', hint: '' };
  }
}

/**
 * `strict` is false for source_type='image' apps, and that is not a relaxation
 * of a safety property — it is the removal of a contract those apps never
 * agreed to (v2.66.2).
 *
 * The {status, version} shape is AppCrane's own convention, and it is a fair
 * thing to demand of an app AppCrane BUILDS: that app declares be.health in
 * deployhub.json and its author is writing the route. A third-party image has
 * never heard of AppCrane. Enforcing the shape there does not detect unhealthy
 * containers, it destroys healthy ones.
 *
 * Measured, not theorised. BookStack answered its /status endpoint with
 * 200 and {"database":true,"cache":true,"session":true} — database connected,
 * cache up, session store working, which is a RICHER health signal than
 * {status, version} — and AppCrane tore the container down for missing two
 * field names. Nothing the operator could have set would have passed: BookStack
 * has no endpoint anywhere that returns AppCrane's shape, so the app was simply
 * undeployable, and so is most of the catalogue behind it.
 *
 * What still holds for an image app: it must answer 200 at the health path
 * within the window. A container that never listens, crashes on boot, or 500s
 * fails exactly as before.
 */
async function probeHealthEndpoint(url, timeoutMs, { strict = true } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  let lastErrorClass = null;
  let lastStatus = null;
  let lastBodyPreview = null;
  let attempt = 0;

  while (Date.now() < deadline) {
    try {
      const res = await fetchAppProbe(url, { signal: AbortSignal.timeout(3000) });
      lastStatus = res.status;
      if (res.ok) {
        const text = await res.text();
        lastBodyPreview = text.slice(0, 200);
        // A third-party image owes us a 200 and nothing more.
        if (!strict) return { ok: true };
        let body;
        try {
          body = JSON.parse(text);
        } catch {
          return {
            ok: false,
            reason: 'not_json',
            detail: `Health endpoint returned 200 but body wasn't JSON. Got: ${JSON.stringify(text.slice(0, 80))}. Expected: {"status": "ok", "version": "<your-app-version>"}`,
          };
        }
        if (body && typeof body === 'object' && body.status !== undefined && body.version !== undefined) {
          return { ok: true };
        }
        return {
          ok: false,
          reason: 'missing_fields',
          detail: `Health endpoint returned JSON but missing required fields. Got: ${JSON.stringify(body).slice(0, 120)}. Expected both "status" and "version" fields.`,
        };
      }
    } catch (e) {
      lastErrorClass = classifyFetchError(e);
      lastError = lastErrorClass.label + (lastErrorClass.code && lastErrorClass.code !== 'UNKNOWN' ? ` [${lastErrorClass.code}]` : '');
    }
    await new Promise(r => setTimeout(r, probeBackoffMs(attempt++)));
  }
  const cls = lastErrorClass;
  return {
    ok: false,
    reason: 'timeout',
    errorCode: cls?.code || null,
    detail: lastError
      ? `No healthy response within ${timeoutMs}ms. Last failure: ${lastError}${cls?.hint ? `. ${cls.hint}` : ''}`
      : `No healthy response within ${timeoutMs}ms (last status: ${lastStatus ?? 'no response'}, last body: ${JSON.stringify(lastBodyPreview ?? '')})`,
  };
}

/**
 * Deploy-time TCP probe — the tcp-ingress counterpart of probeHealthEndpoint,
 * and deliberately the same shape as healthChecker.js's probeTcp so a deploy
 * and the periodic checker agree on what "up" means for a tcp app: a completed
 * TCP handshake on the loopback port the container publishes.
 *
 * Same retry envelope as the HTTP gate — attempts until `timeoutMs` elapses,
 * with the same backoff between them (probeBackoff.js) — because a container
 * needs the same few seconds to bind whatever protocol it speaks. Each attempt gets healthChecker's 5s connect
 * budget, clamped to whatever is left of the envelope so the gate cannot
 * overrun it.
 *
 * The v2.6.10 lesson applies here exactly as it does to the fetch path: report
 * the errno. ECONNREFUSED (nothing bound), ETIMEDOUT (bound but wedged, or
 * packets black-holed) and EHOSTUNREACH send an operator down completely
 * different paths, and a probe that only says "failed" is the silent failure
 * the classifyFetchError work exists to prevent.
 */
const TCP_ATTEMPT_TIMEOUT_MS = 5000;

function tcpConnectOnce(host, port, timeoutMs) {
  // Named `settle` rather than `resolve`: this module imports path.resolve.
  return new Promise((settle) => {
    let settled = false;
    const socket = net.createConnection({ host, port });

    const done = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      settle(result);
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done({ ok: true }));
    socket.once('timeout', () => done({ ok: false, code: 'ETIMEDOUT', label: `no TCP handshake within ${timeoutMs}ms` }));
    socket.once('error', (e) => done({ ok: false, code: e.code || 'UNKNOWN', label: e.message }));
  });
}

async function probeTcpListener(host, port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  let attempt = 0;

  while (Date.now() < deadline) {
    const attemptMs = Math.min(TCP_ATTEMPT_TIMEOUT_MS, deadline - Date.now());
    const result = await tcpConnectOnce(host, port, attemptMs);
    if (result.ok) return { ok: true };
    last = result;
    await new Promise(r => setTimeout(r, probeBackoffMs(attempt++)));
  }

  return {
    ok: false,
    reason: 'timeout',
    errorCode: last?.code || null,
    detail: `No TCP connection accepted on ${host}:${port} within ${timeoutMs}ms. ` +
      `Last failure: ${last?.label || 'none recorded'}${last?.code ? ` [${last.code}]` : ''}`,
  };
}

/**
 * Post-deploy probe — fetches the user-visible index page through Caddy and
 * verifies every asset reference (src=/href=) returns non-404. Catches the
 * "container is up, /api/health is green, users see a white page" failure
 * mode where the frontend asset URLs don't resolve through Caddy's routing
 * for some reason (missing dist, bad APP_BASE_PATH, mis-routed slug, etc.).
 *
 * Returns one of:
 *   { status: 'ok' }
 *   { status: 'missing', missing: [...refs that 404'd] }
 *   { status: 'inconclusive', reason: 'why we couldn't tell' }
 */
async function probeFrontendAssets(slug, env) {
  const caddyPort = process.env.CADDY_HTTP_PORT || '80';
  const basePath = env === 'production' ? `/${slug}/` : `/${slug}-sandbox/`;
  const indexUrl = `http://127.0.0.1:${caddyPort}${basePath}`;

  let html;
  try {
    const r = await fetch(indexUrl, { signal: AbortSignal.timeout(8000), redirect: 'manual' });
    if (r.status >= 300 && r.status < 400) {
      return { status: 'inconclusive', reason: `Caddy returned ${r.status} (likely SSO/auth redirect); cannot probe assets without a token` };
    }
    if (!r.ok) return { status: 'inconclusive', reason: `index page returned ${r.status}` };
    html = await r.text();
  } catch (e) {
    return { status: 'inconclusive', reason: `index fetch failed: ${e.message}` };
  }

  const refs = [];
  const matcher = /\b(?:src|href)=["']([^"']+)["']/gi;
  for (const m of html.matchAll(matcher)) {
    const ref = m[1];
    if (/^(https?:|data:|\/\/|mailto:|tel:|#)/i.test(ref)) continue;
    refs.push(ref);
  }
  if (!refs.length) return { status: 'inconclusive', reason: 'index.html has no asset references to probe' };

  const missing = [];
  for (const ref of refs) {
    const url = ref.startsWith('/')
      ? `http://127.0.0.1:${caddyPort}${ref}`
      : `http://127.0.0.1:${caddyPort}${basePath}${ref.replace(/^\.\//, '')}`;
    try {
      const r = await fetch(url, { method: 'HEAD', signal: AbortSignal.timeout(3000), redirect: 'manual' });
      if (r.status === 404) missing.push(ref);
    } catch (_) { /* network error — don't false-positive */ }
  }

  return missing.length ? { status: 'missing', missing } : { status: 'ok' };
}

function parseResourceLimits(raw) {
  try {
    const parsed = typeof raw === 'string' ? JSON.parse(raw) : (raw || {});
    return {
      max_ram_mb: Number(parsed.max_ram_mb) || 512,
      max_cpu_percent: Number(parsed.max_cpu_percent) || 50,
    };
  } catch (e) {
    return { max_ram_mb: 512, max_cpu_percent: 50 };
  }
}

/** The memory cap, in MB, an app's container is started with. */
export function appMemoryMb(app) {
  return parseResourceLimits(app?.resource_limits).max_ram_mb;
}

/** Memory admission for starting app+env's container (memoryAdmission.js). */
export function admitAppStart({ app, env, userId = null, automatic = false, what = 'deploy', onWarn = 'notify', reservationMb = null, deployId = null, notify, evict }) {
  return admitContainer({
    name: `appcrane-${app.slug}-${env}`, memoryMb: appMemoryMb(app),
    cpus: parseResourceLimits(app?.resource_limits).max_cpu_percent / 100,
    kind: 'app', slug: app.slug, env, appId: app.id, userId, automatic, what, onWarn, deployId,
    ...(reservationMb != null ? { reservationMb } : {}), ...(notify ? { notify } : {}), ...(evict ? { evict } : {}),
  });
}

/**
 * For a route that starts a deploy in the background: refuse it up front when
 * the server has no memory for it, so the caller gets the reason in the
 * response. The refusal is still recorded as a failed deployment with the
 * reason as its log. Warn mode passes here and warns from deployApp itself.
 */
export async function refuseDeployForMemory({ db, app, env, userId }) {
  try {
    await admitAppStart({ app, env, userId, onWarn: 'silent' });
  } catch (e) {
    if (e.code === REFUSED_CODE) {
      db.prepare(`INSERT INTO deployments (app_id, env, status, deployed_by, log, failure_reason, finished_at)
                  VALUES (?, ?, 'failed', ?, ?, ?, datetime('now'))`)
        .run(app.id, env, userId ?? null, `DEPLOY REFUSED: ${e.message}`, `DEPLOY REFUSED: ${e.message}`);
    }
    throw e;
  }
}

/**
 * Allowlist of executables permitted in deployhub.json build/entry commands.
 * Prevents arbitrary command execution via attacker-controlled manifest fields.
 */
const SAFE_EXECUTABLES = new Set([
  'node', 'npm', 'yarn', 'pnpm', 'npx', 'bun',
  'ts-node', 'tsx', 'vite', 'next', 'nuxt', 'tsc', 'react-scripts',
]);

/**
 * Validate a command string from deployhub.json before execution.
 * Throws if the command contains dangerous characters, an absolute path,
 * path traversal, or a non-allowlisted executable.
 */
function validateManifestCommand(value, field) {
  if (!value) return;
  const tokens = value.trim().split(/\s+/);
  const executable = tokens[0];
  if (!SAFE_EXECUTABLES.has(executable)) {
    throw new Error(
      `deployhub.json ${field}: executable "${executable}" is not allowed. ` +
      `Permitted: ${[...SAFE_EXECUTABLES].join(', ')}`
    );
  }
  for (const token of tokens) {
    if (/[;&|`$(){}<>!\n\r]/.test(token)) {
      throw new Error(`deployhub.json ${field}: token "${token}" contains unsafe shell characters`);
    }
    if (token.startsWith('/')) {
      throw new Error(`deployhub.json ${field}: absolute paths are not allowed`);
    }
    if (token.includes('..')) {
      throw new Error(`deployhub.json ${field}: path traversal ("..") is not allowed`);
    }
  }
}

/**
 * Core deploy pipeline.
 * 1. Clone repo (or use uploaded files)
 * 2. npm install
 * 3. npm run build (FE)
 * 4. Write .env file from encrypted vars
 * 5. Symlink shared data dirs
 * 6. Start Docker container on allocated ports
 * 7. Health check
 * 8. Swap 'current' symlink
 * 9. Cleanup old releases (keep last 5)
 */
/**
 * Roll an env back to a prior release ("release as an object"). Re-runs a
 * recorded release from its on-disk release_path via the normal deploy
 * pipeline (which re-uses the cached per-commit image, so no rebuild when the
 * image is still retained). Records a NEW deployment, marks the previously
 * live one rolled_back, and health-checks like any deploy.
 *
 * Shared by POST /api/apps/:slug/rollback/:env and the appcrane_rollback MCP
 * tool so REST and MCP stay in lockstep. Caller is responsible for authz
 * (production rollback must be gated by deploy.production).
 *
 * @param {object} app   - app row (needs id, slug, slot)
 * @param {string} env   - 'production' | 'sandbox'
 * @param {number|undefined} deploymentId - target release id; omit for the previous one
 * @param {number} userId - who triggered it (for the audit/deployed_by column)
 */
export async function rollbackApp(app, env, deploymentId, userId) {
  if (!['production', 'sandbox'].includes(env)) {
    throw new AppError('env must be production or sandbox', 400, 'VALIDATION');
  }
  const db = getDb();

  let target;
  if (deploymentId) {
    target = db.prepare(
      "SELECT * FROM deployments WHERE id = ? AND app_id = ? AND env = ? AND status IN ('live', 'rolled_back')"
    ).get(deploymentId, app.id, env);
  } else {
    // Previous live-or-rolled-back deployment (skip the current live one).
    const history = db.prepare(
      "SELECT * FROM deployments WHERE app_id = ? AND env = ? AND status IN ('live', 'rolled_back') ORDER BY started_at DESC LIMIT 2"
    ).all(app.id, env);
    target = history[1];
  }

  if (!target) throw new AppError('No previous deployment to roll back to', 404, 'NO_ROLLBACK_TARGET');

  // Before the symlink swap and the status updates below, so a refusal leaves
  // the running version and its records exactly as they were. A rollback that
  // does not raise the total (same or smaller cap) is always admitted.
  await admitAppStart({ app, env, userId, what: 'rollback', onWarn: 'silent' });
  recordRollbackEvent(app, env, target, userId);

  // An image app rolls back by re-running the digest it ran before, and it has
  // to be handled BEFORE the release_path check below — an image deploy never
  // writes a release directory, so that check would reject every image
  // rollback as a "pre-rollback-support deploy". Without this branch an image
  // app could be deployed and never recovered, which is the one thing a deploy
  // platform cannot leave missing.
  if (app.source_type === 'image') {
    if (!target.image_ref) {
      throw new AppError(
        `Deployment #${target.id} has no image_ref recorded, so there is no digest to restore. ` +
        `Deploy the app once more to record one, or roll back to a deployment that has it.`,
        409, 'NO_IMAGE_REF',
      );
    }

    // target.image_ref is already the digest-pinned ref deployApp resolved and
    // started. It is passed through as opts.imageRef rather than letting
    // deployApp re-read apps.image_ref, because the app row holds the
    // operator's CURRENT request — if the tag moved (or was edited to a
    // different image) since that deployment, re-resolving it would "roll
    // back" to bytes nobody has ever run here.
    const rollbackInsert = db.prepare(`
      INSERT INTO deployments (app_id, env, version, status, commit_hash, image_ref, deployed_by, log)
      VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)
    `).run(app.id, env, target.version, target.commit_hash, target.image_ref, userId,
      `Rollback to deployment #${target.id} — restarting image ${target.image_ref}`);
    const newId = rollbackInsert.lastInsertRowid;

    db.prepare("UPDATE deployments SET status = 'rolled_back' WHERE app_id = ? AND env = ? AND status = 'live' AND id != ?")
      .run(app.id, env, newId);

    const { getPortsForSlot } = await import('./portAllocator.js');
    const fullApp = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
    const ports = getPortsForSlot(fullApp.slot);
    await deployApp(newId, fullApp, env, ports, {
      imageRef: target.image_ref,
      packageLayerId: target.package_layer_id ?? null,
      commitHash: target.commit_hash,
      releaseCheck: 'skip',
      rollback: true,
    });

    log.info(`Rollback: ${app.slug}/${env} → deployment #${target.id} (image ${target.image_ref}) by user ${userId}`);
    return {
      deployment_id: newId, rollback_to: target.id, version: target.version,
      commit_hash: target.commit_hash, image_ref: target.image_ref,
    };
  }

  if (!target.release_path) throw new AppError('Target deployment has no release_path recorded (pre-rollback-support deploy)', 409, 'NO_RELEASE_PATH');
  if (!existsSync(target.release_path)) throw new AppError(`Release directory missing on disk: ${target.release_path}`, 410, 'RELEASE_GONE');

  const dataDir = resolve(process.env.DATA_DIR || './data');
  const appDir = resolve(join(dataDir, 'apps', app.slug, env));
  if (!appDir.startsWith(dataDir)) throw new AppError('Security: appDir outside dataDir', 500, 'PATH_TRAVERSAL');
  const releaseDir = resolve(target.release_path);
  if (!releaseDir.startsWith(dataDir)) throw new AppError('Security: release_path outside dataDir', 500, 'PATH_TRAVERSAL');

  // Swap the current symlink to the rollback target.
  const currentLink = join(appDir, 'current');
  try { unlinkSync(currentLink); } catch (_) {}
  symlinkSync(releaseDir, currentLink);

  const rollbackInsert = db.prepare(`
    INSERT INTO deployments (app_id, env, version, status, commit_hash, commit_sha, release_path, deployed_by, log, git_ref)
    VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)
  `).run(app.id, env, target.version, target.commit_hash, target.commit_sha || null, releaseDir, userId, `Rollback to deployment #${target.id}`, target.git_ref ?? null);
  const newId = rollbackInsert.lastInsertRowid;

  // v2.53.0: provenance travels with the rollback. Without this the restored
  // deployment row carries the original commit_hash but none of the artifact
  // identity, so the release that is actually running looks less traceable than
  // the one it replaced — the wrong direction for a recovery action.
  db.prepare(`
    UPDATE deployments
       SET artifact_sha256 = ?, artifact_bytes = ?, artifact_filename = ?, declared_commit_sha = ?
     WHERE id = ?
  `).run(
    target.artifact_sha256 ?? null, target.artifact_bytes ?? null,
    target.artifact_filename ?? null, target.declared_commit_sha ?? null, newId,
  );
  (await import('./deployIntegrity.js')).copyLockfile(db, target.id, newId);

  // Mark the previously-live deployment as rolled_back.
  db.prepare("UPDATE deployments SET status = 'rolled_back' WHERE app_id = ? AND env = ? AND status = 'live' AND id != ?")
    .run(app.id, env, newId);

  const { getPortsForSlot } = await import('./portAllocator.js');
  const fullApp = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
  const ports = getPortsForSlot(fullApp.slot);
  await deployApp(newId, fullApp, env, ports, {
    preExtractedDir: releaseDir,
    commitHash: target.commit_hash,
    expectTreeSha: target.tree_sha256 || null,
    releaseCheck: 'skip',
    rollback: true,
  });

  log.info(`Rollback: ${app.slug}/${env} → deployment #${target.id} (v${target.version || '?'}) by user ${userId}`);
  return { deployment_id: newId, rollback_to: target.id, version: target.version, commit_hash: target.commit_hash };
}

/**
 * Promote the current live SANDBOX release to production — the gated
 * sandbox→prod path (Shipper's "promote a tested, healthy release" idea).
 *
 * Gate: there must be a live sandbox deployment AND it must be currently
 * healthy (health_state.is_down = 0) — we don't ship a broken sandbox to prod.
 * The promoted production release is then health-checked by deployApp, which
 * reverts to the previous prod image on failure, so a bad promote can't take
 * production down.
 *
 * - github apps: a FRESH production build (so the bundler bakes the prod
 *   base path /<slug>/ rather than the sandbox's /<slug>-sandbox/).
 * - managed apps: a fresh production build at the exact sandbox commit, like
 *   github apps.
 * - upload apps, and any sandbox release made by appcrane_deploy_artifact:
 *   copies the EXACT tested sandbox release tree into production, rewriting
 *   only the prod .env.
 *
 * Shared by POST /api/apps/:slug/promote and the appcrane_promote MCP tool.
 * Caller is responsible for authz (must require deploy.production).
 */
// Release folders are named releases/<ms>-git. A push-triggered deploy and a
// manual one can start in the same millisecond and pick the same folder, and
// the second clone then fails with "already exists"; never hand out one twice.
let lastReleaseTimestamp = 0;
function releaseTimestamp() {
  lastReleaseTimestamp = Math.max(Date.now(), lastReleaseTimestamp + 1);
  return lastReleaseTimestamp;
}

export async function promoteApp(app, userId, opts = {}) {
  const db = getDb();
  // Dual approval (productionApproval.js): with it on, only a promotion request
  // both sides approved reaches this point; its id travels to deployApp.
  (await import('./productionApproval.js')).assertPromotionApproved({ db, app, opts });
  const approval = opts.approvedPromotionId != null ? { approvedPromotionId: opts.approvedPromotionId } : {};

  const sandboxDeploy = db.prepare(
    "SELECT * FROM deployments WHERE app_id = ? AND env = 'sandbox' AND status = 'live' ORDER BY started_at DESC LIMIT 1"
  ).get(app.id);
  if (!sandboxDeploy) throw new AppError('No live sandbox deployment to promote', 400, 'NO_SANDBOX_DEPLOY');
  if (opts.expectSandboxDeploymentId != null && sandboxDeploy.id !== opts.expectSandboxDeploymentId) {
    throw new AppError(`The live sandbox deployment is #${sandboxDeploy.id}, not #${opts.expectSandboxDeploymentId}; nothing was promoted.`, 409, 'SANDBOX_CHANGED');
  }
  if (sandboxDeploy.git_ref) {
    throw new AppError(
      `Sandbox is running the coder's pull request branch ${sandboxDeploy.git_ref}. Merge the pull request on GitHub, then promote the deploy of ${app.branch || 'main'}.`,
      409, 'PREVIEW_NOT_PROMOTABLE',
    );
  }

  // v2.7.12: promotion gate — only advance a HEALTHY sandbox to production.
  const sbHealth = db.prepare("SELECT is_down FROM health_state WHERE app_id = ? AND env = 'sandbox'").get(app.id);
  if (sbHealth && sbHealth.is_down) {
    throw new AppError('Sandbox is currently unhealthy — fix sandbox before promoting it to production.', 409, 'SANDBOX_UNHEALTHY');
  }

  const rcMod = await import('./releaseCheck.js');
  const delta = opts.releaseCheckDelta ? { mode: rcMod.AUTO_PATCH_DELTA, delta: opts.releaseCheckDelta } : {};
  await rcMod.assertProductionRelease({ db, app, userId, trigger: 'promote', ...delta });
  await admitAppStart({ app, env: 'production', userId, what: 'promote', onWarn: 'silent' });

  const { getPortsForSlot } = await import('./portAllocator.js');
  const prodPorts = getPortsForSlot(app.slot);

  // Image apps promote by running the EXACT digest sandbox ran. Both branches
  // below assume a tree — one rebuilds from a commit, the other copies a
  // release directory — and an image app has neither, so it would fall through
  // to the copy path's "Sandbox release directory missing on disk" error.
  //
  // No rebuild question arises here: the github branch rebuilds so the bundler
  // bakes the prod base path, and a prebuilt image has no build step to bake
  // anything into. The bytes tested in sandbox are the bytes promoted.
  if (app.source_type === 'image') {
    if (!sandboxDeploy.image_ref) {
      throw new AppError(
        `Sandbox deployment #${sandboxDeploy.id} has no image_ref recorded, so there is no digest to promote. ` +
        `Redeploy sandbox to record one.`,
        409, 'NO_IMAGE_REF',
      );
    }

    const ins = db.prepare(`
      INSERT INTO deployments (app_id, env, version, status, commit_hash, image_ref, deployed_by, log)
      VALUES (?, 'production', ?, 'pending', ?, ?, ?, ?)
    `).run(app.id, sandboxDeploy.version, sandboxDeploy.commit_hash, sandboxDeploy.image_ref, userId,
      `Promote from sandbox #${sandboxDeploy.id} — same image ${sandboxDeploy.image_ref}`);
    const newDeployId = ins.lastInsertRowid;

    const fullApp = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
    // Fire-and-forget for the same reason as the branches below: an awaited
    // deployApp outlives the MCP socket timeout and the caller sees a closed
    // connection for a promotion that succeeded.
    deployApp(newDeployId, fullApp, 'production', prodPorts, {
      imageRef: sandboxDeploy.image_ref,
      packageLayerId: sandboxDeploy.package_layer_id ?? null,
      commitHash: sandboxDeploy.commit_hash,
      releaseCheckDelta: opts.releaseCheckDelta,
      ...approval,
    }).catch(err => {
      log.error(`Promote (image) ${newDeployId} for ${app.slug} failed: ${err.message}`);
    });

    log.info(`Promote: ${app.slug} sandbox #${sandboxDeploy.id} → production (image ${sandboxDeploy.image_ref}, deployment #${newDeployId}) by user ${userId}`);
    return {
      deployment_id: newDeployId, status: 'pending', mode: 'image',
      version: sandboxDeploy.version, from_sandbox: sandboxDeploy.id,
      image_ref: sandboxDeploy.image_ref,
    };
  }

  // GitHub-sourced apps: fresh production build so the bundler picks up
  // VITE_BASE_PATH=/<slug>/ instead of the sandbox's /<slug>-sandbox/.
  // v2.21.23: managed apps promote via a fresh clone-and-build at the exact
  // sandbox commit too — same as github. The old managed path copied the
  // sandbox release tree, and its cpSync filter strips every top-level entry
  // named `data` (reserved for the runtime volume symlink). That also deleted a
  // git-tracked `data/` SOURCE dir that an app's Dockerfile `COPY data ./data`
  // needs at build time — so the prod build failed ("file not found in build
  // context: stat data") while sandbox (built from a fresh clone) succeeded.
  // Cloning fresh at the tested commit removes the collision entirely. Only
  // upload apps (no repo to clone) keep the copy path below.
  // A local-backed managed app has no github_url (its repo is on this host), so
  // it is selected by its marker, and FIRST: an unknown marker throws here
  // instead of a github_url that happens to be set deciding the path.
  // A sandbox release made by appcrane_deploy_artifact has no commit to build
  // from: its commit_hash is the bundle's sha256:<digest>, and a git checkout of
  // that fails at once ("expected a hex SHA"). It takes the copy path below on
  // any source type, so production gets the bytes sandbox ran.
  const { isArtifactHash } = await import('./artifactDigest.js');
  const artifactRelease = isArtifactHash(sandboxDeploy.commit_hash);
  if (!artifactRelease && (usesLocalRepo(app) || ((app.source_type === 'github' || app.source_type === 'managed') && app.github_url))) {
    const freshResult = db.prepare(`
      INSERT INTO deployments (app_id, env, version, status, commit_hash, commit_sha, deployed_by, release_label, log)
      VALUES (?, 'production', ?, 'pending', ?, ?, ?, ?, ?)
    `).run(app.id, sandboxDeploy.version, sandboxDeploy.commit_hash, sandboxDeploy.commit_sha || null, userId, sandboxDeploy.release_label ?? null,
      `Promote from sandbox #${sandboxDeploy.id} — fresh production build @ ${sandboxDeploy.commit_hash || 'HEAD'}`);
    const freshDeployId = freshResult.lastInsertRowid;
    // v2.7.12: build production from the EXACT sandbox commit (targetCommit),
    // not the branch tip — production ships precisely what was tested in
    // sandbox. A fresh build (not the sandbox image) is still required so the
    // bundler bakes the prod base path /<slug>/. deployApp clones managed repos
    // with the service-account token, so this works for source_type='managed'.
    deployApp(freshDeployId, app, 'production', prodPorts, { targetCommit: sandboxDeploy.commit_sha || sandboxDeploy.commit_hash, freshBase: opts.freshBase === true, releaseCheckDelta: opts.releaseCheckDelta, ...approval }).catch(err => {
      log.error(`Promote build ${freshDeployId} for ${app.slug} failed: ${err.message}`);
    });
    return { deployment_id: freshDeployId, status: 'pending', mode: 'rebuild', version: sandboxDeploy.version, from_sandbox: sandboxDeploy.id };
  }

  // Upload apps (no git repo) and artifact releases: copy the exact sandbox release tree into production.
  if (!sandboxDeploy.release_path || !existsSync(sandboxDeploy.release_path)) {
    throw new AppError('Sandbox release directory missing on disk (pre-promote-support deploy?)', 409, 'NO_RELEASE_PATH');
  }

  const dataDir = resolve(process.env.DATA_DIR || './data');
  const prodAppDir = resolve(join(dataDir, 'apps', app.slug, 'production'));
  const prodReleasesDir = resolve(join(prodAppDir, 'releases'));
  const prodSharedDir = resolve(join(prodAppDir, 'shared'));
  const sandboxReleaseDir = resolve(sandboxDeploy.release_path);
  for (const p of [prodAppDir, prodReleasesDir, prodSharedDir, sandboxReleaseDir]) {
    if (!p.startsWith(dataDir)) throw new AppError('Security: path outside dataDir', 500, 'PATH_TRAVERSAL');
  }

  const insertResult = db.prepare(`
    INSERT INTO deployments (app_id, env, version, status, commit_hash, deployed_by, release_label, log)
    VALUES (?, 'production', ?, 'deploying', ?, ?, ?, ?)
  `).run(app.id, sandboxDeploy.version, sandboxDeploy.commit_hash, userId, sandboxDeploy.release_label ?? null,
    `Promoted from sandbox deployment #${sandboxDeploy.id}`);
  const newDeployId = insertResult.lastInsertRowid;
  db.prepare(`
    UPDATE deployments
       SET artifact_sha256 = ?, artifact_bytes = ?, artifact_filename = ?, declared_commit_sha = ?
     WHERE id = ?
  `).run(
    sandboxDeploy.artifact_sha256 ?? null, sandboxDeploy.artifact_bytes ?? null,
    sandboxDeploy.artifact_filename ?? null, sandboxDeploy.declared_commit_sha ?? null, newDeployId,
  );

  try {
    // Before anything on disk or in the records moves: past step 5 a failed deploy
    // leaves the running release marked rolled_back, and a secret that cannot be
    // read is known now. deployApp resolves again when it starts the container.
    const envRows = db.prepare('SELECT key, value_encrypted FROM env_vars WHERE app_id = ? AND env = ?').all(app.id, 'production');
    await resolveStoredEnv(app, 'production', envRows);

    // 1. Copy sandbox release tree into production releases/. Only the
    //    sandbox's own top-level .env and data symlinks stay behind: a real
    //    data/ directory, or any nested one, is part of the release.
    const timestamp = releaseTimestamp();
    const newReleaseDir = resolve(join(prodReleasesDir, `${timestamp}-promote`));
    const runtimeLinks = new Set([join(sandboxReleaseDir, '.env'), join(sandboxReleaseDir, 'data')]);
    cpSync(sandboxReleaseDir, newReleaseDir, {
      recursive: true,
      dereference: false,
      filter: (src) => {
        // An uploaded release never carries a .git (utils/safeExtract.js); one
        // uploaded before that rule may still have it.
        if (sandboxDeploy.artifact_sha256 && isGitMetadataName(basename(src))) return false;
        if (!runtimeLinks.has(resolve(src))) return true;
        try { return !lstatSync(src).isSymbolicLink(); } catch (_) { return false; }
      },
    });

    // 2. Rewrite production .env from production env_vars (NEVER copy sandbox env).
    //    The container gets its env from dockerStart; this host file stays outside
    //    the build context. A Secrets Manager value is not written to it.
    const envContent = envRows.map(v => {
      try {
        const plain = decrypt(v.value_encrypted);
        return isSecretRef(plain) ? `# ${v.key} comes from ${isExternalRef(plain) ? 'an outside secret store' : 'Secrets Manager'} at container start` : `${v.key}=${plain}`;
      } catch (_) { return `# ERROR decrypting ${v.key}`; }
    }).join('\n');
    const fullEnv = `${envContent}\nPORT=${prodPorts.prod_be}\nFE_PORT=${prodPorts.prod_fe}\nNODE_ENV=production\n`;
    mkdirSync(prodSharedDir, { recursive: true });
    writeFileSync(join(prodSharedDir, '.env.production'), fullEnv, { mode: 0o600 });
    chmodSync(join(prodSharedDir, '.env.production'), 0o600); // the mode above is for a new file only
    const envDest = join(newReleaseDir, '.env');
    try { unlinkSync(envDest); } catch (_) {}
    symlinkSync(join(prodSharedDir, '.env.production'), envDest);

    // 3. Symlink production shared /data.
    const dataLink = join(newReleaseDir, 'data');
    try { unlinkSync(dataLink); } catch (_) {}
    try { symlinkSync(join(prodSharedDir, 'data'), dataLink); } catch (_) {}

    // 4. Swap current symlink.
    const currentLink = join(prodAppDir, 'current');
    try { unlinkSync(currentLink); } catch (_) {}
    symlinkSync(newReleaseDir, currentLink);

    // 5. Mark any previously-live prod release as rolled_back, then update
    //    the new release row with its on-disk path so observers can find it
    //    while the build runs. release_path is the visible "this is the prod
    //    current" pointer; deployApp will flip status to 'live' once health
    //    passes (or 'failed' on revert), reusing its standard machinery.
    db.prepare("UPDATE deployments SET status = 'rolled_back' WHERE app_id = ? AND env = 'production' AND status = 'live'").run(app.id);
    db.prepare("UPDATE deployments SET release_path = ? WHERE id = ?").run(newReleaseDir, newDeployId);

    // 6. Rebuild production image + start fresh container, health-checked.
    //    v2.7.22: fire-and-forget instead of `await`. The managed-copy path
    //    used to block the caller until deployApp finished (build + health
    //    check, often 30-90s), which exceeded MCP's socket timeout —
    //    appcrane_promote returned "socket connection closed unexpectedly"
    //    even when the promotion succeeded. Now we return immediately with
    //    deployment_id + status='pending' (mirrors the github branch above);
    //    deployApp marks the row live/failed itself when it's done. The
    //    caller polls via appcrane_get_logs / appcrane_wait_deploy.
    const fullApp = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
    deployApp(newDeployId, fullApp, 'production', prodPorts, {
      preExtractedDir: newReleaseDir,
      commitHash: sandboxDeploy.commit_hash,
      expectTreeSha: sandboxDeploy.tree_sha256 || null,
      releaseCheckDelta: opts.releaseCheckDelta,
      ...approval,
    }).catch(e => {
      log.error(`Promote deploy failed for ${app.slug}-production (deployment #${newDeployId}): ${e.message}`);
    });

    log.info(`Promote: ${app.slug} sandbox #${sandboxDeploy.id} → production (deployment #${newDeployId}, pending) by user ${userId}`);
    return { deployment_id: newDeployId, status: 'pending', mode: 'copy', version: sandboxDeploy.version, from_sandbox: sandboxDeploy.id };
  } catch (e) {
    db.prepare("UPDATE deployments SET status = 'failed', finished_at = datetime('now'), log = ?, failure_reason = ? WHERE id = ?").run(`Promote failed: ${e.message}`, `Promote failed: ${e.message}`, newDeployId);
    throw new AppError(`Promote failed: ${e.message}`, 500, 'PROMOTE_FAILED');
  }
}

export async function deployApp(deployId, app, env, ports, opts = {}) {
  const db = getDb();
  // Dual approval: every production deploy is checked here, whichever path
  // started it, before anything is pulled, built or stopped. A rollback, a
  // redeploy of the live release and an approved promotion pass; any other new
  // release is refused and its row marked failed.
  if (env === 'production') {
    try {
      if ((await import('./previews/store.js')).previewOf(app.id, db)) throw new AppError(`${app.slug} is a preview; it runs in sandbox only. Merge its branch and promote the app itself.`, 409, 'PREVIEW_SANDBOX_ONLY');
      (await import('./productionApproval.js')).assertProductionDeployApproved({ db, app, deployId, opts });
    } catch (e) {
      db.prepare(`UPDATE deployments SET status = 'failed', finished_at = datetime('now'), failure_reason = ?, log = COALESCE(log, '') || ?
        WHERE id = ? AND status IN ('pending', 'building', 'deploying')`).run(e.message, `\nRefused: ${e.message}`, deployId);
      throw e;
    }
  }
  recordDeployEvent(deployId, 'started');

  // One read per deploy, before anything is pulled or built: an unresolved
  // Secrets Manager reference fails here and the old container keeps running.
  let storedEnv = null;
  const loadStoredEnv = () => {
    storedEnv ??= resolveStoredEnv(app, env, db.prepare('SELECT key, value_encrypted FROM env_vars WHERE app_id = ? AND env = ?').all(app.id, env));
    return storedEnv;
  };

  // An image app has no release tree — no clone, no bundle, no `current`
  // symlink target. Every step below that reads a file out of a release
  // directory is skipped on this flag rather than being made to tolerate a
  // missing directory, because "tolerate" would mean an image deploy silently
  // taking the defaults meant for a source tree (no dist check, a generated
  // Dockerfile, a symlink verification that throws "has no package.json or
  // deployhub.json" on a directory that was never supposed to exist).
  const isImageDeploy = app.source_type === 'image';

  const dataDir = resolve(process.env.DATA_DIR || './data');
  const appDir = resolve(join(dataDir, 'apps', app.slug, env));
  const releasesDir = resolve(join(appDir, 'releases'));
  const sharedDir = resolve(join(appDir, 'shared'));

  // Security: ensure all paths are within dataDir (prevent path traversal)
  for (const p of [appDir, releasesDir, sharedDir]) {
    if (!p.startsWith(dataDir)) {
      throw new Error(`Security: path ${p} is outside data directory ${dataDir}`);
    }
  }

  mkdirSync(releasesDir, { recursive: true });

  // v2.70.0: the mounts this app actually gets. Always /data first (unchanged,
  // and unreachable from any declared value), then whatever paths the app
  // declared it persists. An app that declares nothing produces a
  // single-element array identical to the literal that used to be inlined at
  // the dockerStart call below, so its argv does not move.
  //
  // Resolved HERE rather than at the call site because the host directories
  // have to exist and be owned correctly before the container is created. The
  // <shared>/data mkdir that used to stand alone above is now the first
  // iteration of the loop below — same path, same recursive create.
  // v2.70.3: the catalogue entry is the FALLBACK, not the source. NULL on the
  // row means nobody has decided, so the entry's measured paths apply — which
  // is what fixes an app that was ALREADY INSTALLED before its entry declared
  // any. Copying the paths only at install time would have left every existing
  // bookstack and odoo losing /config and /var/lib/odoo on every redeploy,
  // which is the entire problem this feature exists to solve.
  //
  // An empty array on the row is NOT null: it is an operator saying "this app
  // persists nothing", and it must beat the entry rather than being read as
  // absence. That is why this checks for null rather than falsiness.
  const declaredVolumePaths = declaredVolumePathsFor({ app, entry: findEntry(app.catalog_slug) });
  const { mounts: containerVolumes, skipped: skippedVolumePaths } =
    resolveVolumeMounts({ sharedDir, paths: declaredVolumePaths });
  // Only the mounts whose directory AppCrane itself owns (/data). A declared
  // volume's path runs through directories the app can replace with a link, so
  // its mkdir and chown happen inside the helper container the seeding step
  // below runs (volumeHelper.js), never by a host path walk.
  const hostOwnedVolumes = containerVolumes.filter((vol) => !vol.base);

  // Bind-mounted volumes inherit host ownership, not container ownership, so
  // /data is chowned to the user the image runs as; otherwise the container
  // gets a read-only /data and apps crash with EACCES on their first write.
  // v2.6.15: the result of the chown is logged; silent failure masked a
  // first-deploy permissions issue (sub-bug C in the deploy #178 report).
  //
  // v2.133.0: where AppCrane is not root (an install running it as `ubuntu`),
  // a host chown cannot take back anything another user owns, so a folder an
  // older appcrane_cp left owned by root (fixed in v2.123.1) stayed unwritable
  // for the app on every later deploy. A refused host chown is retried in a
  // throwaway root container of the pinned helper image (chownTreeAsRoot).
  //
  // The owner is the image's own non-root USER (volumeSeeder.declaredVolumeOwner,
  // the same dbCerts.resolveImageOwner the managed-DB client keys use), else
  // 1000:1000, which images that start as root and drop privileges rely on. It
  // used to be 1000:1000 always, which locked out any image with another uid
  // (the python-fastapi scaffold runs as 10001). Only the mkdir runs here: the
  // image, and so its USER, is not known until it is pulled or built, so the
  // chown runs once, just before the container starts, after the volume
  // seeding below. Nothing writes /data in between.
  //
  // The mkdir runs inside the try below, after the disk-image gate: an env
  // whose image is not mounted has a root-owned, immutable shared/ under the
  // mount point, so it would fail there before the deployment row is marked.
  const prepareHostVolumes = () => {
    for (const vol of hostOwnedVolumes) mkdirSync(vol.host, { recursive: true });
  };

  const deployLogWriter = createDeployLog(deployId, db);
  const deployLog = deployLogWriter.lines;
  const appendLog = deployLogWriter.append;

  log.info(`[deploy:${deployId}] ${app.slug}/${env} started${opts.rollback ? ' (rollback)' : ''}`);

  // Hoisted so the failure handler can remove this attempt's checkout.
  let releaseDir;
  // The in-flight supply-chain verification (services/supplyChainGate.js).
  // Started right after the clone, awaited before anything runs a container.
  // Hoisted so the failure handler can still flush its deploy-log lines when
  // the BUILD is what failed. Stays null for source types that never clone.
  let supplyChainGate = null;
  // Commit pinning (services/deployIntegrity.js): set once a git-sourced
  // deploy has resolved its commit; checked before the build and again
  // before the container swap. Stays null for image and upload deploys.
  let integrity = null;
  // The image this attempt BUILT (null when it reused a cached one or pulled).
  // Pruning only runs after a passing health check, so without this a failed
  // deploy's image stayed on disk forever, and as the newest image it outranked
  // the last good one in the next keep-N-newest prune.
  let attemptImage = null;
  // Who this deploy is for: a person (deployed_by), or nobody (git push,
  // webhook, poller, auto-heal), in which case the app's owners hear about a
  // memory refusal.
  const deployedBy = db.prepare('SELECT deployed_by FROM deployments WHERE id = ?').get(deployId)?.deployed_by ?? null;
  const admissionCtx = { appId: app.id, userId: deployedBy, automatic: deployedBy == null, deployId };
  const gitRef = opts.ref == null ? null : String(opts.ref);
  try {
    if (gitRef !== null) {
      const githubClone = !usesLocalRepo(app) && (app.source_type === 'github' || app.source_type === 'managed') && Boolean(app.github_url);
      if (!gitRef || gitRef.startsWith('-') || isImageDeploy || opts.preExtractedDir || !githubClone) {
        throw new AppError(`Deploying ref ${JSON.stringify(gitRef)} needs a GitHub-connected app built from a fresh clone; '${app.slug}' is not one.`, 400, 'REF_NOT_SUPPORTED');
      }
      db.prepare('UPDATE deployments SET git_ref = ? WHERE id = ?').run(gitRef, deployId);
    }
    // Before the build, so a server with no memory for this container says so
    // now instead of after minutes of building; startApp checks again just
    // before it touches the running container.
    // Every deploy path (AppStudio, PR poller, rename redeploys, …) passes
    // here, so a restore's stopped container is never replaced mid-restore.
    assertNoRestoreInProgress(app.slug, env);
    await loadStoredEnv();
    // A rollback reuses a release or image already on disk, so it is the one
    // deploy that stays allowed on a nearly full disk.
    if (!opts.rollback) {
      const { assertDiskHeadroom } = await import('./hostResources.js');
      await assertDiskHeadroom(`deploy ${app.slug}/${env}`);
    }
    const early = await admitAppStart({ app, env, ...admissionCtx });
    if (early.warned) appendLog(`⚠ ${early.message}`);
    if (early.cpu?.warned) appendLog(`⚠ ${early.cpu.message}`);

    // The env's disk image (appDisk): a brand-new env gets one before anything
    // is written into shared/, and an env that has one must have it mounted, or
    // the build, the volume seeding and the container would all write to the
    // empty directory underneath it.
    const appDisk = await import('./appDisk/index.js');
    await appDisk.ensureDiskForFirstDeploy(app, env);
    await appDisk.assertDiskReadyForStart(app, env);

    prepareHostVolumes();

    // Trim any accumulated release backlog BEFORE cloning, so an app whose disk
    // filled from repeated failed deploys can self-heal on its next attempt
    // instead of hitting ENOSPC again on mkdir. Never touches the live release.
    pruneOldReleases(releasesDir, appDir, 5, appendLog);

    // 1. Clone or locate release
    const timestamp = releaseTimestamp();
    let commitHash = 'unknown';
    // The full SHA beside the short one (migration 150): auto-patch compares
    // commits exactly, and a short prefix can be brute-forced.
    let commitSha = null;
    // v2.5.16: capture the commit message too so the What's New dialog
    // has actual content to show end users on a version bump. Previously
    // only the webhook + manual-upload paths populated this column; the
    // dashboard / MCP deploy path left it NULL, so the dialog rendered a
    // version pill with no body.
    let commitMessage = null;
    // The digest-pinned reference this deploy actually starts, and the version
    // string to record for it. Both stay null for every source type that builds
    // from a tree.
    let pinnedImageRef = null;
    let layerImageRef = null;
    let imageVersion = null;

    // FIRST, ahead of opts.preExtractedDir. rollbackApp and promoteApp both
    // pass a pre-extracted directory for tree-based apps, and an image app has
    // no directory to pass — so if this branch came second, an image app's
    // rollback would either land in the release-directory chain or be
    // unreachable. source_type is the fact that decides; the options object
    // only narrows WHICH image.
    if (isImageDeploy) {
      // rollback/promote pass the exact digest ref recorded against the
      // deployment being restored. app.image_ref is the operator's request
      // ('odoo:19'), which may point at different bytes today than it did when
      // that deployment ran — using it for a rollback would restore a version
      // nobody chose.
      const requestedRef = opts.imageRef || app.image_ref;
      if (!requestedRef) {
        throw new Error(
          `App '${app.slug}' has source_type='image' but no image_ref set. ` +
          `Run appcrane_update_app slug='${app.slug}' image_ref='<name>:<tag>' ` +
          `(e.g. 'odoo:19' or 'ghcr.io/owner/app@sha256:<hex>').`
        );
      }

      const { parseImageRef, pullImage, resolveDigest } = await import('./imageSource.js');
      const parsed = parseImageRef(requestedRef);
      const { foreignImageReason } = await import('./imageRefGuard.js');
      const foreign = foreignImageReason(requestedRef);
      if (foreign) throw new Error(`image_ref ${foreign}`);

      // PULL FIRST, ALWAYS. A tag is a moving pointer on purpose, so
      // redeploying 'odoo:19' has to keep picking up patch releases; preferring
      // a local copy whenever one exists would silently pin every app to
      // whatever it first ran. The registry stays the source of truth.
      //
      // v2.72.0: but a pull FAILURE is no longer fatal when the bytes are
      // already here. A restore onto a bare host is exactly the case where the
      // registry is unreachable or the publisher has deleted the image --
      // measured this year on bitnami/*, medusajs/medusa, vendureio/vendure and
      // crater/crater, all now 404 -- and refusing to start bytes we hold would
      // make the image archive pointless: it would restore the data and then
      // decline to run the app.
      //
      // The archive tag is what makes this work on a classic overlay2 store,
      // where `docker load` does NOT restore RepoDigests, so the digest ref
      // resolves on Docker Desktop and fails on a real Linux server. See
      // imageArchive.js.
      appendLog(`Pulling image ${requestedRef} …`);
      let pullError = null;
      try {
        await pullImage(requestedRef);
      } catch (e) {
        pullError = e;
        const { restoreTagFor } = await import('./imageArchive.js');
        const { inspectImages } = await import('./docker.js');
        const prior = db.prepare(
          "SELECT image_ref FROM deployments WHERE app_id = ? AND env = ? AND image_ref IS NOT NULL"
          + " ORDER BY id DESC LIMIT 1",
        ).get(app.id, env);
        const candidates = [
          requestedRef,
          ...(prior?.image_ref ? [prior.image_ref, restoreTagFor(prior.image_ref)] : []),
        ].filter(Boolean);
        const present = await inspectImages(candidates);
        const localRef = candidates.find((c) => present.has(c));
        if (!localRef) throw e;
        appendLog(`Pull failed (${e.message.split('\n')[0]}) — using the copy already on this host: ${localRef}`);
        log.warn(`[deploy] ${app.slug}/${env}: registry unreachable, running archived image ${localRef}`);
        pinnedImageRef = prior?.image_ref || localRef;
        commitHash = parseImageRef(pinnedImageRef).digest || localRef;
      }
      if (pullError) {
        appendLog(`Image ready (from local archive, registry unavailable): ${pinnedImageRef}`);
      }

      // A tag is a moving pointer on purpose — re-deploying 'odoo:19' is how
      // you pick up a patch release. That makes the tag useless as a record of
      // what ran, so the digest is resolved here and the CONTAINER IS STARTED
      // FROM THE DIGEST, not from the tag. Recording the digest while running
      // the tag would be a false record: the publisher can move the tag between
      // this inspect and the `docker run` below, and the deployment row would
      // then name bytes that were never started.
      let digest = null;
      if (!pullError) {
        digest = await resolveDigest(requestedRef);
        pinnedImageRef = `${parsed.registry ? `${parsed.registry}/` : ''}${parsed.name}@${digest}`;
        commitHash = digest;
        appendLog(`Resolved ${requestedRef} → ${pinnedImageRef}`);
      } else {
        // pinnedImageRef and commitHash were set from the archived copy above.
        // resolveDigest is a REGISTRY lookup, so calling it here would fail for
        // the same reason the pull did.
        digest = parseImageRef(pinnedImageRef).digest;
      }
      db.prepare('UPDATE deployments SET image_ref = ? WHERE id = ?').run(pinnedImageRef, deployId);

      // v2.174.0: an OS-package layer (autoPatch/packageLayerStore.js) applies
      // only to the digest it was built on. image_ref above stays the registry
      // digest; package_layer_id records the layer the container starts from,
      // so rollback, promote and recovery pass it back as opts.packageLayerId.
      const { resolveDeployLayer } = await import('./autoPatch/packageLayerStore.js');
      const pl = await resolveDeployLayer({ db, app, baseRef: pinnedImageRef, requested: opts.packageLayerId, appendLog });
      if (pl.layer) {
        layerImageRef = pl.image;
        db.prepare('UPDATE deployments SET package_layer_id = ? WHERE id = ?').run(pl.layer.id, deployId);
      }

      // deployments.version has to say something and there is no package.json
      // to read it out of. The tag is the only human-meaningful version an
      // image carries; a digest-only ref has no tag, so it falls back to the
      // short digest rather than the literal 'unknown'.
      imageVersion = parsed.tag
        || (digest ? digest.slice('sha256:'.length, 'sha256:'.length + 12) : 'archived');
    } else if (opts.preExtractedDir) {
      releaseDir = resolve(opts.preExtractedDir);
      if (!releaseDir.startsWith(dataDir)) throw new Error('Security: preExtractedDir is outside data directory');
      commitHash = opts.commitHash || 'unknown';
      appendLog(`Using pre-extracted release: ${releaseDir.split('/').pop()}`);

      // v2.53.0: the upload path never reached verifyCommitSha — it lives in
      // the clone branch below — so an uploaded release was deployed with no
      // provenance statement in the log at all. Silence read as "nothing to
      // report" when the truth was "nothing was checked".
      //
      // What IS checkable here: the bundle is already gone (unlinked right
      // after extraction), but the release directory it produced is on disk and
      // its digest is re-computable. Record it now; on a rollback or re-deploy
      // of this same directory, compare it and say so either way.
      try {
        const { digestTree, isArtifactHash } = await import('./artifactDigest.js');
        const tree = digestTree(releaseDir);
        const prior = opts.expectTreeSha || null;

        if (isArtifactHash(commitHash)) {
          const art = db.prepare(
            'SELECT artifact_filename, artifact_bytes, declared_commit_sha FROM deployments WHERE id = ?'
          ).get(deployId) || {};
          appendLog(
            `Release identity: ${commitHash} (SHA-256 of the uploaded bundle, computed by AppCrane`
            + `${art.artifact_filename ? `: ${art.artifact_filename}` : ''}`
            + `${art.artifact_bytes ? `, ${art.artifact_bytes} bytes` : ''}).`,
          );
          if (art.declared_commit_sha) {
            appendLog(
              `Uploader declared commit_sha ${art.declared_commit_sha} — recorded as context, NOT verified. `
              + `The identity above is the one computed from the bytes.`,
            );
          }
        } else {
          appendLog(
            `Release identity: ${commitHash} — NOT a content digest. This release pre-dates artifact `
            + `hashing (or was recorded as 'unknown'), so nothing ties it to a specific set of bytes.`,
          );
        }

        if (prior && prior !== tree.sha256) {
          appendLog(
            `Release tree DRIFTED: recorded ${prior.slice(0, 12)}…, on disk now ${tree.sha256.slice(0, 12)}… `
            + `over ${tree.files} files. The directory changed since it was deployed. This is REPORTED, not `
            + `blocked — an app that writes logs or a database under its own release path drifts by running `
            + `normally, and failing a rollback on that would break recovery during the incident it is for. `
            + `If this app does not write into its release directory, treat the drift as unexplained.`,
          );
        } else if (prior) {
          appendLog(`Release tree verified: ${tree.sha256.slice(0, 12)}… unchanged across ${tree.files} files.`);
        } else {
          appendLog(`Release tree recorded: ${tree.sha256.slice(0, 12)}… over ${tree.files} files.`);
        }
        db.prepare('UPDATE deployments SET tree_sha256 = ? WHERE id = ?').run(tree.sha256, deployId);
      } catch (e) {
        // Digesting a tree is a reporting step. It must not be able to fail a
        // deploy that is otherwise fine.
        appendLog(`Release tree digest unavailable: ${e.message}. Provenance NOT recorded for this deploy.`);
      }
    } else if (usesLocalRepo(app) || ((app.source_type === 'github' || app.source_type === 'managed') && app.github_url)) {
      // v2.6.14: 'github' and 'managed' clone the same way; only the token
      // source differs. github = per-app PAT stored encrypted on the app
      // row. managed = the platform-wide service-account PAT in settings
      // (the same one appcrane_create_managed_app used to create the
      // AMC_<slug> repo). Pre-v2.6.14 the deployer only handled 'github'
      // and managed apps fell through to the "not deployable" error.
      //
      // Phase 2 of moving managed repos off GitHub: a managed app whose
      // apps.repo_backend is 'local' clones from <DATA_DIR>/repos on this host
      // instead (services/managedRepo.js decides, from the column alone). Every
      // other app — including every managed app with repo_backend NULL — takes
      // the GitHub branch below, unchanged.
      const isManaged = app.source_type === 'managed';
      const localRepo = usesLocalRepo(app);
      appendLog(localRepo
        ? `Cloning managed repo AMC_${app.slug} from this host's repository store (branch: ${app.branch || 'main'})...`
        : `Cloning ${isManaged ? 'managed repo ' : ''}${app.github_url} (branch: ${gitRef || app.branch || 'main'})...`);

      releaseDir = resolve(join(releasesDir, `${timestamp}-git`));
      mkdirSync(releaseDir, { recursive: true });
      let restoredEnvPaths = [];

      if (localRepo) {
        // Same two steps as GitHub — shallow clone of the branch, then (for a
        // promote) fetch and detach at the exact tested commit — run by
        // localGit.js with the host's git config, hooks and credential helpers
        // cut off. That isolation matters for a clone: a hooksPath in
        // ~/.gitconfig or GIT_CONFIG_* runs post-checkout on a plain clone
        // (measured). The GitHub branch below still runs git with the ambient
        // environment, exactly as before.
        const { cloneLocalRepoForDeploy, pinLocalDeployClone } = await import('./managedRepo.js');
        await cloneLocalRepoForDeploy(app, releaseDir, app.branch || 'main');
        if (opts.targetCommit && opts.targetCommit !== 'unknown') {
          appendLog(`Pinning to commit ${opts.targetCommit} (exact sandbox release)…`);
          try {
            await pinLocalDeployClone(app, releaseDir, opts.targetCommit, app.branch || 'main');
          } catch (err) {
            throw new Error(`Failed to check out commit ${opts.targetCommit} for promotion (is it on branch '${app.branch || 'main'}' within the last 200 commits?): ${err.message}`);
          }
        }
        // .env files kept OUTSIDE the repository (stored encrypted when an
        // uploaded app was converted, services/envFileStore.js) go back into
        // THIS environment's clone before anything reads or builds it, with this
        // environment's env vars layered on. Paths and key names only in the log.
        const { restoreStoredEnvFiles, describeRestoredEnvFiles } = await import('./envFileStore.js');
        const restoredEnvFiles = restoreStoredEnvFiles(db, app, env, releaseDir, await loadStoredEnv());
        if (restoredEnvFiles.files.length) appendLog(describeRestoredEnvFiles(restoredEnvFiles));
        restoredEnvPaths = restoredEnvFiles.files.map((f) => f.path);
      } else {
        let token = null;
        let installationToken = null;
        if (isManaged) {
          const { getServiceTokenInternal } = await import('./githubService.js');
          token = getServiceTokenInternal();
          if (!token) {
            throw new Error(
              `App '${app.slug}' is source_type='managed' but the GitHub service-account token is not configured on this AppCrane install. ` +
              `A platform_admin needs to set it at Settings → GitHub → "Service-account — AppCrane-managed repos" before managed apps can deploy.`
            );
          }
        } else {
          // v2.75.0: one resolver decides between a GitHub App installation
          // token and the app's stored PAT. It THROWS rather than falling back
          // when an installation is configured and the token cannot be issued —
          // the PAT the operator is retiring must not come back silently. With
          // no installation attached this is the same decrypt() the line it
          // replaced did, errors and all.
          const { resolveGitHubCredential } = await import('./githubCredential.js');
          const cred = await resolveGitHubCredential(app, { patErrors: 'throw' });
          if (cred.source === 'installation') installationToken = cred.token;
          else token = cred.token;
        }

        // The clone URL never carries a credential. It used to be
        // https://<token>@github.com/..., which put the token in argv, in error
        // text, and in the remote URL git writes into the release's .git/config,
        // where it stayed in plain text for as long as the release existed.
        const cloneUrl = app.github_url;

        // An installation token is short-lived and must not outlive this
        // process: it travels in the git child's environment (same mechanism as
        // services/localGit.js), so it is never in argv, in an error string, or
        // in the .git/config git writes into the release directory.
        let gitEnv = null;
        if (installationToken) {
          const { installationGitEnv } = await import('./githubGitAuth.js');
          gitEnv = installationGitEnv(app.github_url, installationToken);
          appendLog('Authenticating as this instance\'s GitHub App (installation token, expires within the hour, never written to disk).');
        } else if (token) {
          // A stored PAT or the managed-app service-account token: same
          // mechanism, so it is never in argv or .git/config either.
          const { tokenGitEnv } = await import('./githubGitAuth.js');
          gitEnv = tokenGitEnv(app.github_url, token);
        }
        const gitOpts = (ms) => (gitEnv
          ? { timeout: ms, stdio: 'pipe', env: gitEnv }
          : { timeout: ms, stdio: 'pipe' });
        const scrubGit = (msg) => scrubToken(scrubToken(String(msg), installationToken), token);

        await cloneGitRelease({
          cloneUrl, branch: gitRef || app.branch || 'main', releaseDir,
          targetCommit: opts.targetCommit, gitOpts, scrubGit, appendLog,
        });
      }

      // Get commit hash, and the commit message (subject + body, %B, trimmed
      // and capped at 2000 chars so a verbose merge-commit body doesn't blow
      // up the row).
      {
        const head = await readReleaseCommit(releaseDir);
        if (head.commitHash !== null) commitHash = head.commitHash;
        if (head.commitSha !== null) commitSha = head.commitSha;
        if (head.commitMessage !== null) commitMessage = head.commitMessage;
      }

      appendLog(`Cloned successfully. Commit: ${commitHash}${commitMessage ? ` — ${commitMessage.split('\n')[0].slice(0, 80)}` : ''}`);

      {
        const { checkRequestedCommit, PIPELINE_WRITTEN } = await import('./deployIntegrity.js');
        if (!commitSha) throw new Error('Deploy integrity: the checkout\'s HEAD commit could not be read, so what would be built cannot be pinned. The deploy was stopped and the running container was not touched.');
        const requested = checkRequestedCommit(opts.targetCommit, commitSha);
        if (!requested.ok) throw new Error(`Deploy integrity: ${requested.message}. The deploy was stopped and the running container was not touched.`);
        integrity = { expectedSha: commitSha, allowed: [...PIPELINE_WRITTEN, ...restoredEnvPaths], pinned: null };
      }

      // v2.3.6: cross-check local HEAD against GitHub's claim for this
      // branch. Mismatch = refuse deploy. supplyChain.authForApp already
      // handles both 'github' (per-app PAT) and 'managed' (service token),
      // so no change needed here for the managed addition.
      //
      // v2.78.2: STARTED here, AWAITED at the container gate ~300 lines below.
      // It is a GitHub round trip (up to 3 attempts, 8s timeout each, 4.5s of
      // backoff between them) and nothing in the build reads its answer — only
      // the decision to start a container does. Awaiting it here made every
      // deploy pay for it before `docker build` was even spawned. The failure
      // behaviour is unchanged: gate.settle() rethrows the verifier's own Error
      // before preflightEntryCheck, dockerStop or dockerStart, so a failed
      // verification still leaves the previous container running and nothing
      // new started. See services/supplyChainGate.js.
      const { startCommitVerification } = await import('./supplyChainGate.js');
      supplyChainGate = startCommitVerification({
        app, releaseDir, branch: gitRef || app.branch || 'main', appendLog,
      });
    } else if (app.source_type === 'upload') {
      // v2.53.2: redeploy an upload app from the release it is already running.
      //
      // v2.53.0 made 'upload' a real source type but only ever reached the
      // deploy path with opts.preExtractedDir set — a bundle in hand. Every
      // other trigger arrives without one: `appcrane_deploy`, a restart-style
      // redeploy, and the rename endpoint, which queues a redeploy for each live
      // environment after moving the app. All of them fell through to the final
      // `else` and threw "not deployable on this AppCrane install", which was
      // false — the release is right there on disk — and in the rename case it
      // ran after the containers had already been stopped, so the app went down
      // and stayed down until someone re-uploaded.
      //
      // Replaying the newest release is what these callers mean. It is the same
      // move managed_legacy makes, minus the deprecation: for an app with no
      // repo, the last artifact IS the source of truth.
      const releases = readdirSync(releasesDir)
        .filter(d => d.includes('upload'))
        .sort()
        .reverse();

      if (releases.length === 0) {
        throw new Error(
          `App '${app.slug}' has source_type='upload' but no release on disk to redeploy. ` +
          `Upload a bundle: POST /api/apps/${app.slug}/deploy/upload, or appcrane_deploy_artifact with a staged token.`
        );
      }

      releaseDir = resolve(join(releasesDir, releases[0]));
      appendLog(`Redeploying the current uploaded release: ${releases[0]}`);
    } else if (app.source_type === 'managed_legacy') {
      // v2.3.1: deprecation branch — replays the last upload-time release
      // dir for apps that pre-date the service-account model. Upload as a
      // feature is gone (POST /api/apps/:slug/upload/:env was removed) so
      // this code only finds artifacts written by older versions of
      // AppCrane. Promote these apps to 'github' or 'managed' to retire it.
      const releases = readdirSync(releasesDir)
        .filter(d => d.includes('upload'))
        .sort()
        .reverse();

      if (releases.length === 0) {
        throw new Error(
          `No legacy release found for app '${app.slug}'. Upload-based deploys were removed in v2.3.1; ` +
          `promote this app to source_type='github' (with a github_url) or 'managed' (service-account repo) to deploy fresh.`
        );
      }

      releaseDir = resolve(join(releasesDir, releases[0]));
      appendLog(`Using legacy upload release (deprecated): ${releases[0]}`);
    } else {
      // v2.6.14: be specific about WHAT'S WRONG instead of recommending
      // a value the app might already have. The pre-fix message said
      // "Set source_type to 'github' or 'managed'" — which read as
      // contradictory for an app whose source_type was already 'managed'
      // but missing github_url (created out-of-band, or row corrupted).
      const st = app.source_type || '(unset)';
      if ((st === 'github' || st === 'managed') && !app.github_url) {
        throw new Error(
          `App '${app.slug}' has source_type='${st}' but no github_url set. ` +
          `Run appcrane_update_app slug='${app.slug}' github_url='https://github.com/<owner>/<repo>' (and, for source_type='github', a github_token too).`
        );
      }
      throw new Error(
        `App '${app.slug}' has source_type='${st}' which is not deployable on this AppCrane install. ` +
        `Valid source_types are 'github' (per-app PAT, github_url required) and 'managed' (service-account-owned AMC_<slug> repo, no per-app PAT). ` +
        `Run appcrane_update_app to set a deployable source_type.`
      );
    }

    // Deploy integrity, first pass: the icon pickup and deployhub.json /
    // vercel.json below write crons, multitenant and the icon from the release
    // tree, so the tree is checked before any of it is acted on.
    if (integrity) {
      const { verifyReleaseTree } = await import('./deployIntegrity.js');
      await verifyReleaseTree({ dir: releaseDir, expectedSha: integrity.expectedSha, allowed: integrity.allowed, stage: 'before reading the manifest' });
    }

    // v2.5.22: auto-pickup app icon from the release dir.
    //
    // Convention: an app can ship a tile icon by committing
    // `public/icon.png` (or .svg / .webp / .jpg) at the repo root. On
    // each deploy we copy it to <DATA_DIR>/apps/<slug>/icon.<ext> — the
    // same path the dashboard upload endpoint (POST /api/apps/:slug/icon)
    // writes to. So all five surfaces light up at once: Dashboard tile,
    // Manage table row, Launcher cards, frame topbar, legacy /portal.
    //
    // Preference order is PNG → SVG → WEBP → JPG → JPEG → GIF. We
    // copy at most one file, wiping any stale-extension siblings so the
    // GET handler doesn't keep serving an old icon under a different
    // extension. Idempotent on each deploy; the manual dashboard upload
    // still works — whichever one ran most recently wins, since both
    // write to the same path.
    // Skipped for an image deploy: the convention is a file committed at
    // public/icon.png in the app's own repo, and an image app has no repo and
    // no release dir to look in.
    if (!isImageDeploy) {
      try {
        const ext = pickUpAppIcon({ releaseDir, dataDir, slug: app.slug });
        if (ext) appendLog(`Picked up app icon from public/icon.${ext}`);
      } catch (e) {
        appendLog(`WARNING: icon pickup failed: ${e.message}`);
      }
    }

    // Read deployhub.json manifest (everything except `version`)
    let manifest = {};
    // null, not join(undefined, …) — there is no releaseDir on the image path.
    const manifestPath = isImageDeploy ? null : join(releaseDir, 'deployhub.json');
    if (isImageDeploy) {
      // A prebuilt image ships no deployhub.json and no package.json, so the
      // manifest is not "missing" — it does not apply. Warning about its
      // absence, as the tree path does, would report a problem that isn't one.
      // The tag resolved above is the version.
      manifest = { version: imageVersion };
    } else if (regularFileInside(releaseDir, manifestPath)) {
      manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    } else if (lstatSync(manifestPath, { throwIfNoEntry: false })) {
      // Same rule as a linked Dockerfile (dockerfileGen.js). Reading through it
      // printed the first bytes of any file the server can read into the deploy log.
      throw new Error('deployhub.json is a symbolic link or not a regular file; commit a regular file or none at all');
    } else {
      appendLog('WARNING: No deployhub.json found. Using defaults.');
    }

    // Validate the `database` block now, before any build work, so a typo fails
    // the deploy in seconds with the field named instead of after a full build —
    // or, worse, deploying an app with no database and no error.
    const manifestDbNeeds = parseManifestDatabase(manifest.database);
    const manifestAccessRules = parseAccessRules(manifest.access);
    const manifestMcp = parseAppMcp(manifest.mcp);

    // A catalogue entry with a `build` recipe (catalogBuildRecipe.js) says how
    // to build a project that ships no Dockerfile and no deployhub.json.
    if (manifest.be?.health && !isHealthPath(manifest.be.health)) {
      throw new Error('deployhub.json be.health must be a path on the app, such as /api/health (it starts with / and has no @, .. or spaces)');
    }
    const { catalogRecipeFor, applyRecipeHealth } = await import('./catalogBuildRecipe.js');
    const catalogRecipe = catalogRecipeFor(app, isImageDeploy);
    if (catalogRecipe) {
      appendLog(`Catalogue build recipe for '${app.catalog_slug}' applies where the repo declares nothing of its own`);
      if (applyRecipeHealth(manifest, catalogRecipe.entry)) appendLog(`Health path from the catalogue entry: ${manifest.be.health}`);
    }

    // Sync the per-tenant DB opt-in from the manifest onto the app row, so the
    // revoke path (which runs outside a deploy) knows whether to purge tenant
    // data. Only touch the column when the manifest states it explicitly, and
    // once production runs, only from production: the row decides what happens
    // to production's tenant data, and a sandbox deploy may be anyone's who can
    // ship code there.
    const ownsRow = () => env === 'production' || !db.prepare("SELECT 1 FROM deployments WHERE app_id = ? AND env = 'production' AND status = 'live'").get(app.id);
    if (typeof manifest.multitenant === 'boolean' && ownsRow()) {
      db.prepare('UPDATE apps SET multitenant = ? WHERE id = ?').run(manifest.multitenant ? 1 : 0, app.id);
    }

    // v2.7.26: sync the cron declaration from deployhub.json into
    // app_cron_jobs. Removed jobs are dropped, new ones added, existing rows
    // updated. cronScheduler.js's tick loop picks them up on the next minute.
    // Bad schedules surface here at deploy time as a hard error rather than
    // silently failing at run time.
    try {
      const { syncCronJobsFromManifest } = await import('./cronScheduler.js');
      const result = syncCronJobsFromManifest(app.id, env, manifest.cron);
      if (result.synced > 0) appendLog(`Synced ${result.synced} cron job(s) from deployhub.json`);
    } catch (e) {
      appendLog(`WARNING: cron sync failed (deploy continues): ${e.message}`);
    }
    try {
      const { syncVercelCronsForRelease } = await import('./vercelCrons.js');
      for (const line of syncVercelCronsForRelease(app.id, env, isImageDeploy ? null : releaseDir)) appendLog(line);
    } catch (e) {
      appendLog(`WARNING: vercel.json cron sync failed (deploy continues): ${e.message}`);
    }

    // Resolve `version` with precedence:
    //   1. package.json:version (always wins for Node apps — the field
    //      developers actually bump)
    //   2. deployhub.json:version (fallback for non-Node apps, e.g. Python/Go)
    //   3. package.json:name (fills `manifest.name` if deployhub.json is absent)
    // This eliminates the drift class where deployhub.json:version goes stale
    // because every Node release bumps package.json but forgets the manifest.
    const pkgPath = isImageDeploy ? null : join(releaseDir, 'package.json');
    if (pkgPath && regularFileInside(releaseDir, pkgPath)) {
      try {
        const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
        if (pkg.version) manifest.version = pkg.version;
        if (!manifest.name && pkg.name) manifest.name = pkg.name;
      } catch (e) {
        appendLog(`WARNING: package.json parse failed (${e.message}); falling back to deployhub.json:version`);
      }
    } else if (pkgPath && lstatSync(pkgPath, { throwIfNoEntry: false })) {
      appendLog('WARNING: package.json is a symbolic link or not a regular file; not reading it, falling back to deployhub.json:version');
    }
    if (manifestPath && existsSync(manifestPath)) {
      appendLog(`Found deployhub.json: ${manifest.name || '(no name)'} v${manifest.version || '(no version)'}`);
    }

    const { values: runtimeEnvVars, decryptFailures, refKeys, refSources } = await loadStoredEnv();

    const bePort = env === 'production' ? ports.prod_be : ports.sand_be;

    // v2.6.10: fail fast when the assigned port is on the WHATWG bad-
    // ports list. Without this guard the container would start fine
    // and the health probe (Node fetch) would silently 0-status with
    // "bad port" — operator chases the deploy log for hours seeing no
    // signal. New apps don't hit this since v2.6.10's getNextSlot
    // skips bad slots; this catches existing apps that were allocated
    // before the fix landed.
    try {
      const { isPortSafe } = await import('./blockedPorts.js');
      if (!isPortSafe(bePort)) {
        throw new Error(
          `PORT_BLOCKED: ${env} backend port ${bePort} is on the WHATWG fetch-spec blocklist. ` +
          `Node fetch() refuses to connect to this port, so the health probe cannot reach the container. ` +
          `Reassign the app's slot — see scripts/reassign-app-slot.js or run "UPDATE apps SET slot = <new_slot> WHERE slug = '${app.slug}'" with a safe slot from getNextSlot.`
        );
      }
    } catch (e) {
      if (e.message?.startsWith('PORT_BLOCKED')) {
        appendLog(e.message);
        throw e;
      }
      // import failure shouldn't block the deploy
    }

    const cranePort = process.env.PORT || 5001;
    const craneUrl = process.env.CRANE_DOMAIN
      ? `https://${process.env.CRANE_DOMAIN}`
      : `http://localhost:${cranePort}`;
    const craneInternalUrl = `http://localhost:${cranePort}`;

    const appBasePath = env === 'production' ? `/${app.slug}/` : `/${app.slug}-sandbox/`;

    const verifyTreeBeforeBuild = async () => {
      if (!integrity) return;
      const { verifyReleaseTree, recordLockfile } = await import('./deployIntegrity.js');
      integrity.pinned = await verifyReleaseTree({ dir: releaseDir, expectedSha: integrity.expectedSha, allowed: integrity.allowed, stage: 'before build' });
      const written = Object.keys(integrity.pinned);
      appendLog(`Deploy integrity: release tree is exactly commit ${integrity.expectedSha}${written.length ? ` (plus files AppCrane wrote: ${written.join(', ')})` : ''}.`);
      for (const line of recordLockfile(db, { appId: app.id, env, deployId, dir: releaseDir })) appendLog(line);
    };

    db.prepare("UPDATE deployments SET status = 'deploying' WHERE id = ?").run(deployId);

    const { dockerAvailable, buildImageIfNeeded, getContainerImage, startApp: dockerStart, stopApp: dockerStop, pruneOldImages, pruneDanglingImages, imageExists, builtImageTag } = await import('./docker.js');
    const { ensureDockerfile, injectAppBasePathArg } = await import('./dockerfileGen.js');
    const { validateDockerfile } = await import('./dockerfileValidator.js');
    const { validateDistConsistency } = await import('./distValidator.js');

    if (!await dockerAvailable()) throw new Error('Docker daemon is not available on this host');

    let image;
    // Which generator built this release, needed 200 lines below to pick the
    // health probe. Null for an image deploy, which never reaches the generator.
    let buildRuntime = null;
    let builtThisDeploy = isImageDeploy;

    if (isImageDeploy) {
      // Nothing to build and nothing to validate a build against: the artifact
      // was pulled above. `image` is the DIGEST ref, never the tag the operator
      // typed, so what starts below is exactly what deployments.image_ref says
      // started.
      image = layerImageRef || pinnedImageRef;
      appendLog(layerImageRef ? `Image ready: ${pinnedImageRef} with its package layer ${layerImageRef}` : `Image ready (pulled, digest-pinned): ${image}`);
    } else {

    // Pre-build: if the app committed a `dist/`, verify it's not stale.
    // Catches the "white page on live" failure mode where index.html
    // references hashed asset names that don't exist on disk anymore.
    const distCheck = validateDistConsistency(releaseDir);
    for (const w of distCheck.warnings) appendLog(`⚠ ${w}`);
    if (!distCheck.valid) {
      throw new Error(
        `DIST_OUT_OF_SYNC: committed ${distCheck.foundDistAt} is stale.\n` +
        distCheck.errors.map(e => '  • ' + e).join('\n')
      );
    }
    if (distCheck.foundDistAt) {
      appendLog(`Committed ${distCheck.foundDistAt} validated — index.html references resolve.`);
    }

    // v2.21.10: an app with no Dockerfile that also isn't a Node app can't use
    // the Node-only dockerfileGen. Build it with Nixpacks (Python/Go/Ruby/
    // static/…) if the binary is on the host; otherwise fail with a clear ask.
    const hasDockerfile = existsSync(join(releaseDir, 'Dockerfile'));
    // A PHP release is built by dockerfileGenPhp.js, which ensureDockerfile
    // dispatches to. Without composer.json here a PHP app with no package.json
    // never reaches the generator at all and falls through to Nixpacks.
    const isNodeApp = existsSync(join(releaseDir, 'package.json'))
      || existsSync(join(releaseDir, 'composer.json'));

    if (!hasDockerfile && !isNodeApp) {
      const { nixpacksAvailable, nixpacksBuild } = await import('./nixpacks.js');
      const { imageTagFor } = await import('./docker.js');
      if (!(await nixpacksAvailable())) {
        throw new Error(
          'NO_BUILD_METHOD: this app ships no Dockerfile and is not a Node app, so AppCrane ' +
          'cannot auto-build it. Install `nixpacks` on the deploy host ' +
          '(https://nixpacks.com/docs/install) to build Python/Go/Ruby/static/etc., or add a Dockerfile.'
        );
      }
      appendLog('No Dockerfile + non-Node app → building with Nixpacks…');
      // nixpacks runs on this host and follows links.
      assertNoOutsideLinks(releaseDir);
      const { nixpacksFileReason } = await import('./imageRefGuard.js');
      for (const name of ['nixpacks.toml', 'nixpacks.json']) {
        const file = join(releaseDir, name);
        const why = existsSync(file) ? nixpacksFileReason(readFileSync(file, 'utf8')) : null;
        if (why) throw new Error(`${name}: ${why}`);
      }
      image = imageTagFor(app.slug, env, commitHash);
      await verifyTreeBeforeBuild();
      await nixpacksBuild({
        releaseDir, tag: image, slug: app.slug, env,
        onLog: (line) => { if (deployLog.length < 500) appendLog(`  ${line}`); },
      });
      appendLog(`Image ready (Nixpacks): ${image}`);
      builtThisDeploy = true;
    } else {
      const { pinnedPhpVersionFor, describePhpBuild } = await import('./phpVersion.js');
      const pinnedPhpVersion = pinnedPhpVersionFor(db, app.id, env);
      const { buildKitEnabled } = await import('./buildkitMode.js');
      const { userProvided, runtime, php, node } = ensureDockerfile({ releaseDir, manifest, appBasePath, craneUrl, craneInternalUrl, buildkit: buildKitEnabled(), slug: app.slug, recipe: catalogRecipe?.recipe || null, pinnedPhpVersion });
      buildRuntime = runtime ?? null;

      if (userProvided) {
        const expectedPort = manifest?.port || manifest?.be?.port || 3000;
        const { valid, errors, warnings } = validateDockerfile(releaseDir, { expectedPort });
        for (const w of warnings) appendLog(`⚠ Dockerfile: ${w}`);
        if (!valid) throw new Error(`Dockerfile validation failed:\n${errors.map(e => '  • ' + e).join('\n')}`);
        injectAppBasePathArg(join(releaseDir, 'Dockerfile'));
        appendLog('Using app-provided Dockerfile (validated)');
      } else if (runtime === 'php') {
        appendLog(describePhpBuild(php));
        db.prepare('UPDATE deployments SET php_version = ? WHERE id = ?').run(php.version, deployId);
      } else {
        const { describeNodeBuild } = await import('./nodeVersion.js');
        appendLog(describeNodeBuild(node));
        for (const w of node.warnings) appendLog(`⚠ ${w}`);
      }

      await verifyTreeBeforeBuild();
      appendLog('Building docker image...');
      const wasCached = opts.freshBase === true ? false : !!(await builtImageTag(app.slug, env, commitHash));
      image = await buildImageIfNeeded({
        slug: app.slug,
        env,
        contextDir: releaseDir,
        commitHash,
        appBasePath,
        onLog: (line) => { if (deployLog.length < 500) appendLog(`  ${line}`); },
        freshBase: opts.freshBase === true,
        appDockerfile: !!userProvided,
      });
      appendLog(`Image ready: ${image}`);
      if (!wasCached) attemptImage = image;
      builtThisDeploy = !wasCached;
      const { imageBaseInfo } = await import('./docker.js');
      const base = await imageBaseInfo(image);
      if (base) db.prepare('UPDATE deployments SET base_image = ?, base_digest = ? WHERE id = ?').run(base.image, base.digest, deployId);
    }
    }

    // v2.78.2: THE CONTAINER GATE. The supply-chain verification started right
    // after the clone and has been running alongside everything since — the
    // manifest read, the dist check, the Dockerfile generation and the build.
    // This is the first point where its answer is needed, and it is deliberately
    // ahead of all three things that touch a container:
    //
    //   preflightEntryCheck  `docker create` + `docker cp`, never started
    //   dockerStop           tears down the version currently serving traffic
    //   dockerStart          starts the new one
    //
    // settle() rethrows the verifier's error unchanged, so a mismatch — or an
    // unanswerable check under the default fail-closed policy — aborts with the
    // same message, the same 'failed' deployment status and the same audit trail
    // it produced when this was awaited at the clone. Nothing has been stopped
    // and nothing has been started at this point.
    if (env === 'production') await (await import('./releaseCheck.js')).enforceReleaseCheckInDeploy({ app, deployId, releaseDir: isImageDeploy ? null : releaseDir, commit: commitHash, image, manifest, opts, appendLog });
    if (supplyChainGate) await supplyChainGate.settle();
    if (integrity) {
      const { verifyReleaseTree } = await import('./deployIntegrity.js');
      await verifyReleaseTree({ dir: releaseDir, expectedSha: integrity.expectedSha, allowed: integrity.allowed, pinned: integrity.pinned, stage: 'before container swap' });
      appendLog(`Deploy integrity: release tree still exactly commit ${integrity.expectedSha} before the container swap.`);
    }

    // Supply chain: SBOM, SLSA provenance and this instance's signature for the
    // image, then verify-before-run, both before anything is stopped. Under
    // enforce an unsigned or tampered image ends the deploy here with the
    // previous version still serving; under warn it is logged and the deploy goes on.
    {
      const { attestDeployImage } = await import('./imageTrust/attest.js');
      const { enforceImageTrust } = await import('./imageTrust/verify.js');
      await attestDeployImage({ db, app, env, deploymentId: deployId, image, fresh: builtThisDeploy, commitSha: integrity?.expectedSha || null, builder: buildRuntime || (isImageDeploy ? 'pull' : null), appendLog });
      await enforceImageTrust({ db, slug: app.slug, env, image, onLog: appendLog, what: 'deploy' });
    }

    // v2.6.16: pre-flight entry-exists check. Validate that the entry
    // declared in deployhub.json actually resolves in the built image
    // BEFORE we stop the old container or hand off to the 30s health
    // probe. Converts a 30s mystery timeout (the common
    // monorepo-build-vs-flat-entry mismatch) into a 1s actionable
    // error with suggested candidates spelled out.
    if (manifest.be?.entry) {
      const { preflightEntryCheck } = await import('./preflightCheck.js');
      appendLog(`Pre-flight: validating be.entry "${manifest.be.entry}" against built image…`);
      const pf = await preflightEntryCheck({ image, entry: manifest.be.entry });
      if (pf.skipped) {
        appendLog(`Pre-flight skipped (${pf.skipped}); proceeding to health check.`);
      } else if (!pf.ok) {
        for (const line of pf.message.split('\n')) appendLog(line);
        // Old container is still running — we have NOT called dockerStop yet,
        // so the previous version stays live and serving traffic.
        throw new Error(`Pre-flight: ${pf.shortReason}. See deploy log for suggested candidates and fix.`);
      } else {
        appendLog('Pre-flight passed.');
      }
    }

    // An automatic recreate of this env (the host.docker.internal repair) may
    // be replacing the container right now; wait for it, so this deploy's
    // container is the one left running.
    await (await import('./containerRecreate.js')).waitForAutomaticRecreate(app, env, { onWait: appendLog });

    // Capture old image tag so we can revert if health check fails (Feature 9)
    let prevImage = null;
    try { prevImage = await getContainerImage(app.slug, env); } catch (_) {}
    // Set by the managed-database block below; the rollback start reuses it.
    let dbCertMounts = [];
    // The database scope the container is started with, as the
    // appcrane.db-scope label APPCRANE-DB reads (hostFirewall/dbDesired.js).
    let dbScope = null;

    // Checked again after the build, before the running container is stopped.
    await appDisk.assertDiskReadyForStart(app, env);
    await dockerStop(app.slug, env).catch(() => {});

    // v2.7.30: surface env injection in the deploy log — KEY NAMES ONLY,
    // never values. Lets an operator confirm a var actually reached the
    // container (e.g. ANTHROPIC_API_KEY) without shelling in or exposing the
    // secret. If a key is in this list, the `-e` flag was set; if the app
    // still doesn't see it, the app is reading a baked .env, not process.env.
    const injectedKeys = Object.keys(runtimeEnvVars);
    appendLog(
      injectedKeys.length
        ? `Injecting ${injectedKeys.length} env var(s) into container: ${injectedKeys.join(', ')}`
        : 'No app env vars to inject (env_vars empty for this app/env).'
    );
    for (const label of [...new Set(refKeys.map((k) => refSources[k]))]) {
      appendLog(`Resolved from ${label}: ${refKeys.filter((k) => refSources[k] === label).join(', ')}`);
    }
    // v2.7.30: a value that fails to decrypt was previously dropped silently —
    // the container came up missing the secret with zero signal. Make it loud.
    if (decryptFailures.length) {
      appendLog(
        `WARNING: ${decryptFailures.length} env var(s) failed to decrypt ` +
        `(ENCRYPTION_KEY mismatch?) and were OMITTED from the container: ${decryptFailures.join(', ')}`
      );
    }

    // v2.65.0: managed database credentials, under the variable names THIS app's
    // catalogue entry declares (apps.catalog_slug -> appCatalog.json `needs`),
    // or, for a custom app, its deployhub.json `database` block.
    // Runs AFTER the app's own env vars are in the map and reads from it, so an
    // env var the user set by hand wins over the injected credential — see
    // applyManagedDbEnv. Key names only in the log; the password is a value and
    // never appears.
    {
      // A manifest-declared database is provisioned here when it does not exist
      // yet. Only when the manifest is the source: a catalogue entry's database
      // stays an explicit action. A failure throws and fails the deploy, which is
      // better than starting an app that was told it has a database and doesn't.
      // Under "Separate sandbox database" a sandbox deploy provisions and
      // injects the sandbox's own database instead — see injectManagedDbForEnv.
      const mdbEnv = await injectManagedDbForEnv({
        app, env, runtimeEnvVars, claimedKeys: decryptFailures, manifestNeeds: manifestDbNeeds, appendLog, image,
      });
      // The client certificate directory, read-only, for THIS container only.
      // Kept apart from containerVolumes so the volume seeder never treats it
      // as an app data mount.
      dbCertMounts = mdbEnv.mounts || [];
      dbScope = mdbEnv.separateSandbox ? SANDBOX_TENANT : '';
      if (mdbEnv.manifestIgnored) {
        appendLog(
          `Managed database: the deployhub.json "database" block was ignored — this app's ` +
          `catalogue entry '${app.catalog_slug}' declares its database and wins.`
        );
      }
      if (mdbEnv.separateSandbox && mdbEnv.engine) {
        appendLog(`Managed ${mdbEnv.engine} database: this sandbox uses its own database (Separate sandbox database is on).`);
      }
      if (mdbEnv.injected.length) {
        appendLog(
          `Managed ${mdbEnv.engine} database: injected ${mdbEnv.injected.length} ` +
          `credential var(s): ${mdbEnv.injected.join(', ')}`
        );
      }
      if (mdbEnv.deferred.length) {
        appendLog(
          `Managed ${mdbEnv.engine} database: kept this app's OWN value for ` +
          `${mdbEnv.deferred.join(', ')} (an env var you set wins over the injected credential).`
        );
      }
      if (!mdbEnv.injected.length && !mdbEnv.deferred.length && mdbEnv.reason && (app.catalog_slug || manifestDbNeeds)) {
        appendLog(`Managed database: nothing injected (${mdbEnv.reason}).`);
      }
    }
    // APP_BASE_PATH is intentionally NOT set at runtime: Caddy strips the slug
    // prefix before requests reach the container, so backends must mount at '/'.
    // The variable is build-time only (bundlers need it for asset URLs) — see
    // bugs/2026-04-26-appcrane-app-base-path-resolution.md
    Object.assign(runtimeEnvVars, {
      CRANE_URL: craneUrl,
      CRANE_INTERNAL_URL: craneInternalUrl,
    });

    // v2.8.3: the email service is available to EVERY app, no per-app toggle.
    // Inject the service token (provisioning one on first deploy if absent)
    // plus a container-reachable internal URL — `localhost` inside a container
    // is the container itself, so we point CRANE_INTERNAL_URL at the docker
    // host-gateway. With this, any app's server can POST to /api/service/email.
    {
      const { getServiceTokenPlaintext, issueServiceToken } = await import('./appServiceToken.js');
      const token = getServiceTokenPlaintext(app) || issueServiceToken(app.id);
      runtimeEnvVars.APPCRANE_SERVICE_TOKEN = token;
      runtimeEnvVars.CRANE_INTERNAL_URL = `http://host.docker.internal:${cranePort}`;
      appendLog('Injected APPCRANE_SERVICE_TOKEN + host-gateway CRANE_INTERNAL_URL (email service)');
    }
    { const llm = (await import('./llmGateway/env.js')).llmGatewayEnv(app, env); Object.assign(runtimeEnvVars, llm); if (Object.keys(llm).length) appendLog(`LLM gateway: injected ${Object.keys(llm).join(', ')} (provider keys stay in AppCrane)`); }
    { const notice = (await import('./aiAct/transparency.js')).aiNoticeEnv(getDb(), app); Object.assign(runtimeEnvVars, notice); if (notice.APPCRANE_AI_NOTICE) appendLog('AI transparency notice: injected APPCRANE_AI_NOTICE, APPCRANE_AI_NOTICE_TEXT'); }

    // v2.97.0: the key the app checks its identity headers with (appcrane-tenant
    // verifyIdentity). Every app, multitenant or not: forged identity is a
    // risk for any app that reads X-AppCrane-* headers.
    runtimeEnvVars.APPCRANE_IDENTITY_SECRET = identitySecretFor(getDb(), app.id, env);
    appendLog('Injected APPCRANE_IDENTITY_SECRET (verifies X-AppCrane-* identity headers)');

    // Per-tenant DB (cooperative model): point the app at its tenant root under
    // the mounted /data. The app derives <org>/u<userId>/db.sqlite from the
    // identity headers it already receives. See server/services/tenants.js.
    if (manifest.multitenant) {
      runtimeEnvVars.APPCRANE_TENANT_ROOT = '/data/tenants';
      const quotaMb = Number(manifest.tenant_quota_mb);
      if (Number.isFinite(quotaMb) && quotaMb > 0) {
        runtimeEnvVars.APPCRANE_TENANT_QUOTA_BYTES = String(Math.floor(quotaMb * 1024 * 1024));
        appendLog(`Multitenant: injected APPCRANE_TENANT_ROOT + per-tenant quota ${quotaMb}MB`);
      } else {
        appendLog('Multitenant: injected APPCRANE_TENANT_ROOT=/data/tenants');
      }
    }

    // v2.70.3: give a brand-new bind mount the one thing a named volume has
    // and a bind mount does not — the image's own content at that path.
    //
    // Measured: a bind mount of an empty host directory over a path the image
    // seeds MASKS it (ls -A = 0), while a named volume over the same path is
    // populated from the image (ls -A = 1). So declaring '/config' on bookstack
    // or '/var/lib/odoo' on odoo — the whole point of the volume_paths column —
    // would have handed the first boot an empty directory where the image had
    // put its default configuration. For several catalogue images that is a
    // first-run re-initialisation; for some it is a container that never starts.
    //
    // Here rather than at the mkdir above, because seeding needs the IMAGE, and
    // the image is not resolved (pulled, digest-pinned, or built) until now. It
    // is still before the container is created, which is the only ordering that
    // matters: after the mkdir the mount exists, after this it is populated,
    // and only then does anything run against it.
    //
    // Seeds ONCE, keyed on the host directory being empty. A mount with content
    // is the app's live state and is never written to — see volumeSeeder.js for
    // why the gate is the disk itself and not a flag. A failure throws, on
    // purpose: an empty mount that reports a successful deploy is the same
    // outcome this exists to prevent.
    const { seedNewVolumeMounts, declaredVolumeOwner } = await import('./volumeSeeder.js');
    const mountOwner = await declaredVolumeOwner(image);
    const seedResult = await seedNewVolumeMounts({ image, volumes: containerVolumes, owner: mountOwner });
    for (const line of seedResult.log) appendLog(line);

    // The host-owned mounts (/data) go to the image's user now that it is
    // known (mountOwner); see prepareHostVolumes above. Each result is logged
    // with its path: "the app cannot write /data" must be visible.
    {
      const { chownTreeAsRoot, ensureHelperImage } = await import('./docker.js');
      const { HELPER_IMAGE } = await import('./volumeHelper.js');
      const owner = mountOwner;
      for (const vol of hostOwnedVolumes) {
        try {
          const how = await chownTreeAsRoot({ hostDir: vol.host, owner, image: HELPER_IMAGE, ensureImage: ensureHelperImage });
          appendLog(`chown ${owner} ${vol.host} (${vol.container}) → ok${how === 'container' ? ' in a root helper container (refused on the host)' : ''}`);
        } catch (e) {
          appendLog(`chown ${owner} ${vol.host} (${vol.container}) → failed (${e.message}). App may hit EACCES on ${vol.container} writes if its container runs as a non-root user.`);
        }
      }
    }

    const stagedRules = isImageDeploy ? null : stageManifestRules(app.id, env, manifestAccessRules);
    const limits = parseResourceLimits(app.resource_limits);
    await dockerStart({
      slug: app.slug,
      env,
      image,
      hostPort: bePort,
      // The port the image listens on. AppCrane's own build always produces
      // 3000; a third-party image has no reason to agree (odoo is 8069, nginx
      // is 80), so an image app declares its own. Passed straight from the
      // column, NULL included — startApp normalises NULL to the 3000 default.
      containerPort: app.container_port,
      // What the image is started WITH. NULL for every app that has not
      // declared one, which is every app that exists today, and NULL means
      // "run the image's own ENTRYPOINT/CMD" — the behaviour before this
      // parameter existed. An image whose entrypoint needs a subcommand
      // (keycloak `start-dev`, minio `server /data`) previously printed its
      // usage banner, exited 0, and failed the health probe as if the app were
      // broken.
      command: parseContainerCommand(app.container_command),
      envVars: runtimeEnvVars,
      volumes: [...containerVolumes, ...dbCertMounts],
      memoryMb: limits.max_ram_mb,
      cpus: limits.max_cpu_percent / 100,
      addHostGateway: true,
      dbScope,
      admission: { ...admissionCtx, onWarn: 'silent' },
    });
    appendLog(`Container started: appcrane-${app.slug}-${env} (host port ${bePort})`);
    if (containerVolumes.length > 1) {
      appendLog(
        `Persistent mounts: ${containerVolumes.map((v) => v.container).join(', ')} ` +
        '(bind-mounted from this app\'s shared directory, so they survive the ' +
        'rm -f + recreate every redeploy performs)',
      );
    }
    for (const s of skippedVolumePaths) {
      appendLog(`Volume path ${s.path} not mounted separately — it is already inside the ${s.coveredBy} mount.`);
    }

    // Health-validate the new container; revert to previous image on failure (Feature 9).
    // v2.2.11: health check is now mandatory. If manifest.be.health is unset
    // we assume the /api/health convention and require the same contract:
    // 200 + JSON with {status, version}. Apps without a health endpoint used
    // to deploy "successfully" then leave the dashboard's version/health
    // columns blank forever, with no signal to the developer that anything
    // was wrong.
    //
    // v2.42.0: the gate is protocol-aware, and the two protocols do NOT prove
    // the same thing. For an http app nothing changes: 200 + JSON carrying
    // {status, version} — the app booted far enough to route a request and
    // report its own identity. A tcp app is on the platform precisely because
    // it does not speak HTTP (a CONNECT proxy cannot answer GET /api/health),
    // so the strongest assertion available without knowing its protocol is
    // that something completed a TCP handshake on the port. That says nothing
    // about which protocol is bound, which version is running, or whether a
    // single real request would succeed — a green deploy for a tcp app is a
    // strictly weaker statement than for an http app, and any operator reading
    // "Health check passed" on a tcp app should read it that way.
    //
    // v2.45.0: HEALTH FOLLOWS THE CONTROL PLANE, so a 'dual' app takes the HTTP
    // branch — deliberately, not by oversight. Note both branches probe the same
    // LOOPBACK port; the choice is handshake vs HTTP, and the handshake proves
    // only that a socket is bound. That is the most a pure-tcp app can offer. A
    // dual app does speak HTTP on that port, so handing it the handshake would
    // be a pure downgrade: a container that accepts connections and answers
    // nothing passes the handshake, so a dual app whose control plane is wedged
    // would deploy GREEN and be promoted over a working previous image. Hence
    // === 'tcp', never !== 'http' — publishing a raw port and being unable to
    // speak HTTP are different facts, and only the second earns the weaker gate.
    //
    // Ingress type is read fresh from the row, not from the `app` argument:
    // callers build that object from several different queries (and rollback
    // re-reads it), so the column is not guaranteed to be on it.
    const { ingress_type } = getIngressForApp(db, app.id);
    const isTcpIngress = ingress_type === 'tcp';

    // apps.health_path sits between the manifest and the default because an
    // image app has no manifest to declare one in, and /api/health is an
    // AppCrane-build convention a stock image has no reason to serve — probing
    // it would 404 and mark a working container unhealthy. The column is NULL
    // for every tree-based app, so their behaviour is unchanged.
    const probeTarget = resolveHealthProbe({ manifest, app, runtime: buildRuntime, catalogBuild: Boolean(catalogRecipe) });
    const healthPath = probeTarget.path;
    const healthSource = probeTarget.source;
    const healthUrl = `http://localhost:${bePort}${healthPath}`;
    // Both protocols probe the LOOPBACK port every container publishes, never
    // the public one — same rule as healthChecker.js: the gate must pass before
    // the operator opens the firewall, and must not depend on a public_port
    // allocation existing.
    if (isTcpIngress) {
      appendLog(`Validating new container health with a TCP connect to 127.0.0.1:${bePort} (30s, ingress_type=tcp — handshake only, no status/version assertion)…`);
    } else {
      appendLog(`Validating new container health at ${healthPath} (30s, ${healthSource})…`);
    }

    // v2.6.17: boot-watch races the HTTP probe. If the container
    // exits or restarts within the first 5s, boot-watch wins and we
    // capture the FULL container log (no --tail) — preserving the
    // first-attempt stderr that the v2.6.15 tail-200 capture would
    // otherwise miss in a restart loop. Happy path: container stays
    // up, boot-watch resolves with crashed=false, probe wins as
    // usual.
    const containerNameForWatch = `appcrane-${app.slug}-${env}`;
    const { watchBootForEarlyCrash } = await import('./bootWatch.js');

    // Third-party images and generated PHP builds are held to "answers 200",
    // not to AppCrane's own {status, version} body contract — see
    // probeHealthEndpoint and resolveHealthProbe.
    const strictHealth = probeTarget.strict;
    const probePromise = isTcpIngress
      ? probeTcpListener('127.0.0.1', bePort, 30000)
      : probeHealthEndpoint(healthUrl, 30000, { strict: strictHealth });
    const bootCrashSignal = watchBootForEarlyCrash({ containerName: containerNameForWatch, windowMs: 5000 })
      .then((r) => (r.crashed ? r : new Promise(() => {})));

    let healthResult;
    let bootCrash = null;
    const winner = await Promise.race([
      probePromise.then((r) => ({ kind: 'probe', r })),
      bootCrashSignal.then((r) => ({ kind: 'boot_crash', r })),
    ]);
    if (winner.kind === 'boot_crash') {
      bootCrash = winner.r;
      // Synthesize a healthResult so the existing failure path below
      // runs (rollback, notification). Mark it so v2.6.15's
      // tail-200 capture is skipped — we already have the full log.
      healthResult = {
        ok: false,
        reason: 'boot_crash',
        detail: `Container ${bootCrash.reason} after ${Math.round(bootCrash.elapsedMs / 1000)}s`,
      };
    } else {
      healthResult = winner.r;
    }

    if (!healthResult.ok) {
      appendLog(`Health check failed (${healthResult.reason}): ${healthResult.detail}`);

      // v2.6.17: surface the full-log capture before the
      // truncated tail-200 capture below. When we got here via
      // boot-watch, we already have the original stderr; emit it
      // first so it's directly above the "Container state" line
      // in the deploy log.
      if (bootCrash) {
        if (bootCrash.logTail && bootCrash.logTail.length > 0) {
          appendLog('── container stdout/stderr (full boot log, captured before restart-loop overwrote it) ──');
          for (const line of bootCrash.logTail) appendLog(`  ${line}`);
          appendLog('── end container output ──');
        } else {
          appendLog('Container produced no output before crash (process exited before writing to stdout/stderr).');
        }
      }

      // v2.6.15: capture diagnostics from the failing container BEFORE
      // dockerStop destroys it. Previously the container was rm'd with
      // its logs, leaving the operator with "fetch failed" and zero
      // evidence. Now we capture container state (running / exited +
      // exit code + OOM flag + start/finish times) and a 200-line tail
      // of stdout/stderr into the deploy log, so the failure stays
      // diagnosable from the persisted deployments.log row.
      const containerName = `appcrane-${app.slug}-${env}`;
      try {
        const inspectOut = execFileSync('docker', ['inspect', containerName, '--format',
          '{{.State.Status}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.State.Error}}|{{.State.StartedAt}}|{{.State.FinishedAt}}',
        ], { stdio: 'pipe', timeout: 5000 }).toString().trim();
        const [status, exitCode, oom, err, startedAt, finishedAt] = inspectOut.split('|');
        appendLog(`Container state: status=${status}${exitCode !== '0' ? ` exit=${exitCode}` : ''}${oom === 'true' ? ' OOM-KILLED' : ''}${err ? ` err="${err}"` : ''} started=${startedAt}${finishedAt && finishedAt !== '0001-01-01T00:00:00Z' ? ` finished=${finishedAt}` : ''}`);
      } catch (e) {
        appendLog(`docker inspect ${containerName} failed: ${e?.stderr?.toString().trim() || e.message}`);
      }
      try {
        const logsOut = execFileSync('docker', ['logs', '--tail', '200', containerName], { stdio: 'pipe', timeout: 10000 }).toString();
        if (logsOut.trim()) {
          appendLog(`── container stdout/stderr (last 200 lines) ──`);
          for (const line of logsOut.trimEnd().split('\n')) appendLog(`  ${line}`);
          appendLog(`── end container output ──`);
        } else {
          appendLog(`Container produced no stdout/stderr (process exited before printing, or wrote to a file).`);
        }
      } catch (e) {
        appendLog(`docker logs ${containerName} failed: ${e?.stderr?.toString().trim() || e.message}`);
      }

      await dockerStop(app.slug, env).catch(() => {});
      revertStagedManifestRules(stagedRules);
      let revertRefused = null;
      if (prevImage) {
        appendLog(`Reverting to previous image: ${prevImage}`);
        // Same command and same mounts as the forward start. A rollback that
        // dropped either would bring the app back in a shape it has never run
        // in — no command means the previous image now exits 0, and fewer
        // mounts means the recovery container cannot see the state the failed
        // one was writing.
        await appDisk.assertDiskReadyForStart(app, env)
          .then(() => dockerStart({ slug: app.slug, env, image: prevImage, hostPort: bePort, containerPort: app.container_port, command: parseContainerCommand(app.container_command), envVars: runtimeEnvVars, volumes: [...containerVolumes, ...dbCertMounts], memoryMb: limits.max_ram_mb, cpus: limits.max_cpu_percent / 100, dbScope, admission: false }))
          .catch((e) => { if (/^DISK_/.test(e?.code || '')) revertRefused = e; });
        if (revertRefused) appendLog(`Previous version not started: ${revertRefused.message}`);
      }
      const restoreNote = revertRefused
        ? `The previous version was NOT restored: ${revertRefused.message}`
        : prevImage
        ? 'Previous version restored.'
        : 'Container destroyed (first deploy, no previous version to fall back to). See deploy log above for container output captured before rollback.';
      throw new Error(
        isTcpIngress
          ? `New container failed TCP health check on 127.0.0.1:${bePort}: ${healthResult.detail}\n` +
            `A tcp-ingress app only has to accept a TCP connection on the port AppCrane publishes; ` +
            `nothing accepted one. Make sure the process listens on 0.0.0.0 inside the container ` +
            `(a listener bound to 127.0.0.1 there is unreachable from the host) and on the port declared in deployhub.json. ` +
            `${restoreNote}`
          : `New container failed health check at ${healthPath}: ${healthResult.detail}\n` +
            `Add a route that returns JSON like {"status":"ok","version":"1.0.0"} ` +
            `(declare the path in deployhub.json as be.health, or use the default /api/health). ` +
            `${restoreNote}`
      );
    }
    appendLog('Health check passed');

    // Background workers: only now, so a deploy that fails keeps the ones it had.
    try {
      const { syncWorkers } = await import('./appWorkers.js');
      const n = syncWorkers(db, app.id, env, manifest.workers);
      if (n) appendLog(`${n} background worker(s) from deployhub.json will start in this container`);
    } catch (e) { appendLog(`WARNING: background workers were not changed (deploy continues): ${e.message}`); }

    // keep = retention + 1: the image just started, plus the ones behind it.
    // At the default (1) that leaves the PREVIOUS commit's image on the host,
    // which is what lets a rollback to it restart rather than rebuild.
    pruneOldImages(app.slug, env, imagesToKeep(app));
    // Reclaim dangling layers from failed/interrupted prior builds (safe — never touches in-use images).
    // The step containers an interrupted classic build leaves behind keep those
    // images in use, so they go first (services/buildLeftovers.js).
    import('./buildLeftovers.js')
      .then(({ pruneBuildLeftovers }) => pruneBuildLeftovers())
      .catch(() => pruneDanglingImages());

    // 7. Update current symlink (remove old even if target is gone).
    // This is the atomic publish step — until it lands, the release isn't
    // visible to the worker / enhancement lookups. We validate after the
    // flip so a partial deploy can't quietly leave the app in the
    // "deployed but unfindable" state described in the
    // 2026-05-02 current-symlink-missing triage.
    //
    // Skipped entirely for an image deploy. There is no release directory to
    // point `current` at, and the verification below would be the loudest
    // failure of the lot: it demands the target hold a package.json or a
    // deployhub.json, which is a statement about a source tree. A healthy
    // odoo:19 container would have failed the deploy on that line.
    if (!isImageDeploy) {
      const currentLink = resolve(join(appDir, 'current'));
      try { unlinkSync(currentLink); } catch (e) {} // ignore if doesn't exist
      symlinkSync(resolve(releaseDir), currentLink);
      if (!existsSync(currentLink)) {
        throw new Error(`Deploy verification failed: current symlink at ${currentLink} did not resolve after creation`);
      }
      if (!existsSync(join(currentLink, 'package.json')) && !existsSync(join(currentLink, 'deployhub.json'))) {
        throw new Error(`Deploy verification failed: current symlink target ${releaseDir} has no package.json or deployhub.json`);
      }
      appendLog(`Updated current symlink → ${releaseDir.split('/').pop()}`);
    }

    if (!isImageDeploy) storeManifestRules(app.id, env, manifestAccessRules);
    if (!isImageDeploy) {
      storeManifestMcp(app.id, env, manifestMcp);
      // Tool poisoning (appMcp/toolPins.js): a flagged or, in production, changed
      // tool definition is withheld from agents until an owner approves it.
      try {
        const { withheld } = checkDeclaredAtDeploy(getDb(), app, env, manifestMcp);
        for (const [name, w] of withheld) appendLog(`WARNING: MCP tool '${name}' is withheld from agents: ${w.reason}. An app owner approves it on the app's page.`);
      } catch (e) {
        appendLog(`WARNING: MCP tool check failed: ${e.message}`);
      }
    }
    // 8. Update deployment record
    deployLogWriter.finish();
    appendLog(`Deploy complete! Version: ${manifest.version || 'unknown'}`);
    // release_path stays NULL for an image deploy — nothing was written to
    // disk, and a path recorded here would be a directory that does not exist.
    // rollbackApp reads this column, which is why it needed an image branch of
    // its own rather than the release_path check it hard-fails on.
    db.prepare(`
      UPDATE deployments SET status = 'live', version = ?, commit_hash = ?, commit_sha = COALESCE(?, commit_sha), commit_message = ?, release_path = ?, finished_at = datetime('now'), log = ?
      WHERE id = ?
    `).run(manifest.version || 'unknown', commitHash, commitSha, commitMessage, isImageDeploy ? null : releaseDir, deployLogWriter.text(), deployId);
    recordDeployEvent(deployId, 'succeeded');
    // Refresh AI codebase context in background after production deploy —
    // there is no codebase to index for an image app.
    if (env === 'production' && !isImageDeploy) {
      ensureCodebaseContext(app.slug, releaseDir).catch(err => log.warn(`Context refresh failed for ${app.slug}: ${err.message}`));
    }

    // 9. Persist health endpoint from manifest
    if (manifest.be?.health) {
      db.prepare(`
        INSERT INTO health_configs (app_id, env, endpoint)
        VALUES (?, ?, ?)
        ON CONFLICT(app_id, env) DO UPDATE SET endpoint = excluded.endpoint
      `).run(app.id, env, manifest.be.health);
      appendLog(`Health endpoint set to ${manifest.be.health}`);
    }

    // 10. Ensure Caddy has routes for this app
    try {
      const { reloadCaddy } = await import('./caddy.js');
      const result = await reloadCaddy();
      if (result.success) {
        appendLog('Caddy config updated');
      } else {
        appendLog(`Caddy update skipped: ${result.error || 'not available'}`);
      }
    } catch (e) {
      appendLog(`Caddy update skipped: ${e.message}`);
    }

    // 10b. Post-deploy frontend asset probe. Catches the "white page on live"
    // class of bug — container is healthy, /api/health is green, but Caddy
    // returns 404 for one or more script/style refs in the served index.
    // Result is persisted on the deployment row so MCP agents can read it.
    let frontendAssets = null;
    try {
      const probe = await probeFrontendAssets(app.slug, env);
      frontendAssets = probe.status;
      if (probe.status === 'missing') {
        const sample = probe.missing.slice(0, 5).join(', ');
        const more = probe.missing.length > 5 ? ` (+${probe.missing.length - 5} more)` : '';
        appendLog(`⚠ frontend_assets=missing — Caddy 404'd: ${sample}${more}`);
      } else if (probe.status === 'inconclusive') {
        appendLog(`frontend_assets=inconclusive — ${probe.reason}`);
      } else {
        appendLog('frontend_assets=ok — every asset reference resolved through Caddy');
      }
    } catch (e) {
      appendLog(`Frontend probe error: ${e.message}`);
    }
    try {
      db.prepare('UPDATE deployments SET frontend_assets = ?, log = ? WHERE id = ?')
        .run(frontendAssets, deployLogWriter.text(), deployId);
    } catch (_) {}

    // Cleanup old releases (keep last 5, never the live one).
    pruneOldReleases(releasesDir, appDir, 5, appendLog);

    // Send notification
    try {
      const { notifyDeploy } = await import('./emailService.js');
      await notifyDeploy(app, env, manifest.version || 'unknown', 'success');
    } catch (e) {}

    // A new production version mails the app's owners and admins its What's
    // New (services/appWhatsNewMail.js). Queued only; never fails the deploy.
    if (env === 'production') {
      try {
        const { queueAppUpgradeMail } = await import('./appWhatsNewMail.js');
        const r = queueAppUpgradeMail({ db, app, deployId });
        if (r.status === 'sent') appendLog(`What's new e-mail queued for ${r.sent} owner(s) and admin(s)`);
      } catch (e) {
        log.warn(`[app-whats-new] ${app.slug}: ${e.message}`);
      }
    }

    // 11. Dependency CVE scan (v2.52.0). REPORT-ONLY, and deliberately the
    // last thing that happens: the container is live, the symlink is flipped,
    // the deployment row already says 'live' and the success notification has
    // already gone out. Nothing below this point can change the deploy's
    // outcome, which is the property that matters — these apps belong to other
    // teams who did not choose this control, and a scanner that can fail
    // someone else's deploy over a transitive advisory is a blocking gate
    // wearing a reporting label.
    //
    // scanApp does not throw by contract; the catch is here anyway because the
    // contract is the thing most likely to be broken by a future edit, and the
    // cost of being wrong about it is a deploy that reports failure after
    // having fully succeeded.
    try {
      const { scanApp } = await import('./appScan.js');
      // scanApp dispatches on source_type: a tree-based app has its lockfiles
      // read, and a source_type='image' app has the DIGEST recorded against
      // this deployment scanned by a containerised Trivy. Both land as one row
      // in app_vuln_scans and neither can change the outcome above.
      const scan = await scanApp(db, app, env, 'deploy');
      // The reason is logged, not just the status. 'skipped' with no
      // explanation is the line an operator cannot act on, and it is the line
      // an image app produces when the scanner is not installed on the box.
      appendLog(
        `Dependency scan: ${scan.status}`
        + `${scan.package_count ? ` (${scan.package_count} packages)` : ''}`
        + `${scan.error ? ` — ${scan.error}` : ''}`,
      );
    } catch (e) {
      log.warn(`[appScan] post-deploy scan failed for ${app.slug}/${env}: ${e.message}`);
    }

    return { success: true, version: manifest.version };

  } catch (error) {
    // The verification may still be in flight, or may have finished while the
    // BUILD was the thing that failed. Either way its deploy-log lines belong in
    // the log, in front of the failure, exactly where they appeared when it was
    // awaited at the clone. flush() never throws, so it cannot mask `error`.
    if (supplyChainGate) await supplyChainGate.flush();
    appendLog(`DEPLOY FAILED: ${error.message}`);

    // A failed deploy's checkout is dead weight — the live `current` symlink
    // still points at the last-good release. Remove this attempt's dir (if it's
    // under releases/ and isn't the live one) so repeated failures don't fill
    // the disk, then trim any older backlog. This is what stops the ENOSPC.
    try {
      if (releaseDir && resolve(releaseDir).startsWith(resolve(releasesDir))) {
        const link = join(appDir, 'current');
        const liveTarget = existsSync(link) ? resolve(readlinkSync(link)) : null;
        if (resolve(releaseDir) !== liveTarget) {
          rmSync(releaseDir, { recursive: true, force: true });
          appendLog(`Removed failed release checkout: ${basename(releaseDir)}`);
        }
      }
    } catch (_) { /* best-effort */ }
    try { pruneOldReleases(releasesDir, appDir, 5, appendLog); } catch (_) {}

    if (attemptImage) {
      const { discardImage } = await import('./docker.js');
      if (await discardImage(attemptImage)) appendLog(`Removed failed deploy image: ${attemptImage}`);
    }

    db.prepare(`
      UPDATE deployments SET status = 'failed', finished_at = datetime('now'), log = ?, failure_reason = ?
      WHERE id = ?
    `).run(deployLogWriter.text(), String(error.message).slice(0, 2000), deployId);
    recordDeployEvent(deployId, 'failed', error);

    // Send failure notification. A memory refusal has already told the right
    // people to try again later (memoryAdmissionMail.js).
    if (error.code !== REFUSED_CODE) {
      try {
        const { notifyDeploy } = await import('./emailService.js');
        await notifyDeploy(app, env, 'unknown', 'failed', error.message);
      } catch (e) {}
    }

    throw error;
  }
}

// Test seam. probeHealthEndpoint decides whether a container lives or is
// destroyed, and its two modes differ only in what they accept as a BODY — a
// difference no deploy-level test can observe without a real container. Exported
// so test/image-health-contract.test.js can drive it against real HTTP servers
// returning real BookStack-shaped payloads, rather than asserting on source text.
export const __testables = { probeHealthEndpoint };
