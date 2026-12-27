// appcrane-tenant — cooperative per-tenant DB helper for apps hosted on AppCrane.
//
// Derives an isolated SQLite DB path per (org, user) from the platform-signed
// identity headers AppCrane forwards to every request (see the AppCrane README,
// "Identity contract for deployed apps" §4). Enable it by setting
// `"multitenant": true` in your deployhub.json; AppCrane then injects
// APPCRANE_TENANT_ROOT and purges a tenant's dir when their access is revoked.
//
// IMPORTANT: the org + path derivation here MUST stay byte-identical to
// AppCrane server-side (server/services/tenants.js). If the two disagree,
// purge-on-revoke and the app would target different files. Keep them in sync.

import { mkdirSync, statSync, readdirSync } from 'fs';
import { join, basename } from 'path';
import { createRequire } from 'module';
import { createHmac, timingSafeEqual } from 'crypto';

// Read a header from an Express req (req.get), a Node req (req.headers), or a
// plain headers object — so the helper works regardless of the app's framework.
function header(req, name) {
  if (!req) return '';
  if (typeof req.get === 'function') return req.get(name) || '';
  const h = req.headers || req;
  return (h[name] || h[name.toLowerCase()] || '');
}

/**
 * org slug from an email: the domain after the last '@', lowercased and
 * restricted to [a-z0-9.-]. Missing/malformed → 'unknown'. The sanitisation
 * also makes the value safe as a single path segment (no '/' or '..').
 */
export function orgFromEmail(email) {
  const parts = String(email || '').toLowerCase().split('@');
  const domain = parts.length > 1 ? parts.pop() : '';
  const slug = domain.replace(/[^a-z0-9.-]/g, '');
  // '.' and '..' are path-traversal segments (e.g. a@.. → join(root,'..') escapes
  // the tenant root). No real domain is pure dots, so reject them.
  if (!slug || slug === '.' || slug === '..') return 'unknown';
  return slug;
}

// ── Signed identity (1.2.0) ────────────────────────────────────────────────
//
// AppCrane's proxy strips client-sent X-AppCrane-* headers, but only traffic
// that goes THROUGH the proxy is covered: a raw tcp/dual port, or (measured on
// Docker Desktop) a sibling container reaching this app's loopback publish via
// host.docker.internal, arrives with whatever headers the sender chose. So
// /api/identity/verify signs what it issues with a secret only this app holds,
// injected as APPCRANE_IDENTITY_SECRET, and verifyIdentity() rejects anything
// it did not sign. AppCrane's server imports these same functions, so the two
// sides cannot disagree about what is signed.

/** The headers covered by the signature, in signing order. */
export const IDENTITY_SIGNED_HEADERS = Object.freeze([
  'X-AppCrane-User', 'X-AppCrane-User-Id', 'X-AppCrane-User-Email', 'X-AppCrane-User-Name',
  'X-AppCrane-User-Role', 'X-AppCrane-App-Role', 'X-AppCrane-Is-Admin', 'X-AppCrane-App-Roles',
]);
export const IDENTITY_MAX_AGE_SEC = 300;

/** base64url HMAC-SHA256 over the version, timestamp and every signed header (absent = empty). */
export function signIdentity(secret, ts, get) {
  const lines = ['appcrane-identity-v1', String(ts),
    ...IDENTITY_SIGNED_HEADERS.map((h) => `${h.toLowerCase()}:${get(h) ?? ''}`)];
  return createHmac('sha256', secret).update(lines.join('\n')).digest('base64url');
}

// 1.3.0: v1 left out X-AppCrane-Auth-Via ('app-key' when the caller used a
// personal app sign-in key), so off the proxy it could be deleted and a script
// call passed off as a browser session. v2 signs it too, in its own header, so
// apps on an older appcrane-tenant keep verifying v1 unchanged.
export const IDENTITY_SIGNED_HEADERS_V2 = Object.freeze([...IDENTITY_SIGNED_HEADERS, 'X-AppCrane-Auth-Via']);

/** Like signIdentity, over IDENTITY_SIGNED_HEADERS_V2 (sent as X-AppCrane-Identity-Sig-V2). */
export function signIdentityV2(secret, ts, get) {
  const lines = ['appcrane-identity-v2', String(ts),
    ...IDENTITY_SIGNED_HEADERS_V2.map((h) => `${h.toLowerCase()}:${get(h) ?? ''}`)];
  return createHmac('sha256', secret).update(lines.join('\n')).digest('base64url');
}

// 1.4.0: v3 adds when the person behind a browser session last authenticated
// (X-AppCrane-Auth-Time, unix seconds) and with which second factor
// (X-AppCrane-Auth-Mfa: totp, recovery_code, idp or none), so an app can
// require recent authentication itself. Sent beside v1 and v2, which keep
// their exact signed strings for apps on older versions.
export const IDENTITY_SIGNED_HEADERS_V3 = Object.freeze([...IDENTITY_SIGNED_HEADERS_V2, 'X-AppCrane-Auth-Time', 'X-AppCrane-Auth-Mfa']);

/** Like signIdentityV2, over IDENTITY_SIGNED_HEADERS_V3 (sent as X-AppCrane-Identity-Sig-V3). */
export function signIdentityV3(secret, ts, get) {
  const lines = ['appcrane-identity-v3', String(ts),
    ...IDENTITY_SIGNED_HEADERS_V3.map((h) => `${h.toLowerCase()}:${get(h) ?? ''}`)];
  return createHmac('sha256', secret).update(lines.join('\n')).digest('base64url');
}

function sameSig(expected, sig) {
  const a = Buffer.from(expected);
  const b = Buffer.from(sig);
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Check the request's identity headers against APPCRANE_IDENTITY_SECRET (or
 * opts.secret) and return { userId, email, org, authVia }. Throws on a missing,
 * forged, altered or expired signature. A request whose headers came from
 * anywhere but this app's own /verify call cannot pass.
 *
 * authVia (1.3.0) is 'app-key' or 'session' when the v2 signature vouches for
 * it, and null when only v1 was checked: an AppCrane older than 2.125.14, or a
 * request with the v2 signature removed. Treat null as "not known to be a
 * browser session". requireV2: true rejects v1-only requests outright.
 *
 * authTime and mfa (1.4.0) come only from a v3 signature: authTime is the unix
 * second the person last signed in or stepped up (null for a key, or when v3
 * is absent), mfa the factor behind it ('none' when there was none).
 * requireV3: true rejects anything older.
 */
export function verifyIdentity(req, { secret = process.env.APPCRANE_IDENTITY_SECRET, maxAgeSec = IDENTITY_MAX_AGE_SEC, now = Date.now(), requireV2 = false, requireV3 = false } = {}) {
  if (!secret) throw new Error('appcrane-tenant: no APPCRANE_IDENTITY_SECRET to verify the identity signature with');
  const get = (h) => { const v = header(req, h); return v === '' ? undefined : String(v); };
  const sigV3 = get('X-AppCrane-Identity-Sig-V3');
  const sigV2 = get('X-AppCrane-Identity-Sig-V2');
  const sig = get('X-AppCrane-Identity-Sig');
  const ts = get('X-AppCrane-Identity-Ts');
  if (!(sigV3 || sigV2 || sig) || !ts || !/^\d+$/.test(ts)) throw new Error('appcrane-tenant: identity signature missing');
  if (!sigV3 && requireV3) throw new Error('appcrane-tenant: identity signature v3 missing');
  if (!sigV3 && !sigV2 && requireV2) throw new Error('appcrane-tenant: identity signature v2 missing');
  const ok = sigV3 ? sameSig(signIdentityV3(secret, ts, get), sigV3)
    : sigV2 ? sameSig(signIdentityV2(secret, ts, get), sigV2) : sameSig(signIdentity(secret, ts, get), sig);
  if (!ok) throw new Error('appcrane-tenant: identity signature does not match');
  const age = Math.floor(now / 1000) - Number(ts);
  if (age > maxAgeSec || age < -60) throw new Error(`appcrane-tenant: identity signature expired (${age}s old)`);
  const email = get('X-AppCrane-User-Email') || '';
  return {
    userId: String(get('X-AppCrane-User-Id') || '').replace(/[^0-9]/g, ''), email, org: orgFromEmail(email),
    authVia: sigV3 || sigV2 ? (get('X-AppCrane-Auth-Via') || 'session') : null,
    authTime: sigV3 && /^\d+$/.test(get('X-AppCrane-Auth-Time') || '') ? Number(get('X-AppCrane-Auth-Time')) : null,
    mfa: sigV3 ? (get('X-AppCrane-Auth-Mfa') || 'none') : null,
  };
}

/**
 * True when the verified identity authenticated within maxAgeSec. A request
 * without a v3 authTime (a key, an older AppCrane) is never recent.
 */
export function authenticatedWithin(identity, maxAgeSec, now = Date.now()) {
  return Number.isInteger(identity?.authTime) && Math.floor(now / 1000) - identity.authTime <= maxAgeSec;
}

/**
 * Where to send the person to step up: AppCrane re-authenticates them and
 * returns them to returnUrl, which must be on this app's own host (anything
 * else is refused there). craneUrl is AppCrane's origin, e.g. https://crane.example.test.
 */
export function stepUpUrl({ craneUrl, app, returnUrl }) {
  const p = new URLSearchParams({ app: String(app), return: String(returnUrl) });
  return `${String(craneUrl).replace(/\/+$/, '')}/api/identity/step-up/app?${p}`;
}

/**
 * { org, userId } for the request. Throws if the request carries no identity.
 * When APPCRANE_IDENTITY_SECRET is set (AppCrane 2.97.0+ injects it), the
 * identity must also carry a valid signature: forged headers throw.
 */
export function tenantKey(req) {
  if (process.env.APPCRANE_IDENTITY_SECRET) {
    const { org, userId } = verifyIdentity(req);
    if (!userId) throw new Error('appcrane-tenant: no tenant identity on request (missing X-AppCrane-User-Id)');
    return { org, userId };
  }
  const email = header(req, 'X-AppCrane-User-Email');
  const userId = String(header(req, 'X-AppCrane-User-Id')).replace(/[^0-9]/g, '');
  if (!userId) {
    throw new Error('appcrane-tenant: no tenant identity on request (missing X-AppCrane-User-Id)');
  }
  return { org: orgFromEmail(email), userId };
}

/** Absolute tenant dir, e.g. /data/tenants/acme.com/u42. Created unless create:false. */
export function tenantDir(req, { root = process.env.APPCRANE_TENANT_ROOT || '/data/tenants', create = true } = {}) {
  const { org, userId } = tenantKey(req);
  const dir = join(root, org, 'u' + userId);
  if (create) mkdirSync(dir, { recursive: true });
  return dir;
}

/** Absolute path to the tenant's db.sqlite (dependency-free — no better-sqlite3 needed). */
export function tenantDbPath(req, opts) {
  return join(tenantDir(req, opts), 'db.sqlite');
}

/**
 * Open the tenant's SQLite DB with better-sqlite3 (an optional peer dependency).
 * better-sqlite3 is required lazily, so apps that only need tenantDbPath() (or
 * use a different SQLite driver) don't have to install a native module.
 *
 * `opts.migrations` (1.1.0): an ordered list of schema steps, each a SQL string
 * or a function given the open database. The file is upgraded lazily, on the
 * first open after a deploy, keyed on PRAGMA user_version: step i runs only if
 * user_version <= i, all pending steps run in one IMMEDIATE transaction, and
 * user_version is set to the list's length. So with thousands of tenant files
 * none is upgraded twice, none is left half-upgraded, and two requests opening
 * the same file at once upgrade it once. Append steps; never edit or remove one
 * that has shipped. A file whose user_version is ahead of the list (code rolled
 * back) is opened unchanged.
 */
export function tenantDb(req, opts = {}) {
  let Database;
  try {
    Database = createRequire(import.meta.url)('better-sqlite3');
  } catch {
    throw new Error(
      'appcrane-tenant: tenantDb() needs better-sqlite3 installed (optional peer dependency). ' +
      'Run `npm i better-sqlite3`, or call tenantDbPath() for a dependency-free path.'
    );
  }
  const db = new Database(tenantDbPath(req, opts));
  if (opts.migrations?.length) {
    try {
      migrate(db, opts.migrations);
    } catch (err) {
      db.close();
      throw err;
    }
  }
  return db;
}

function migrate(db, steps) {
  const version = () => db.pragma('user_version', { simple: true });
  if (version() >= steps.length) return;
  // Another connection may be upgrading this file right now: wait for its lock
  // rather than failing with SQLITE_BUSY.
  db.pragma('busy_timeout = 10000');
  db.transaction(() => {
    // Re-read under the write lock: whoever held it before us may have upgraded.
    for (let i = version(); i < steps.length; i++) {
      const step = steps[i];
      if (typeof step === 'function') step(db);
      else db.exec(step);
    }
    db.pragma(`user_version = ${steps.length}`);
  }).immediate();
}

// ── Per-tenant file storage ────────────────────────────────────────────────

/** Absolute path to the tenant's storage dir (`<tenantDir>/storage/`), created unless create:false. */
export function tenantStorageDir(req, opts = {}) {
  const dir = join(tenantDir(req, opts), 'storage');
  if (opts.create !== false) mkdirSync(dir, { recursive: true });
  return dir;
}

/**
 * Safe absolute path for a named file inside the tenant's storage dir. `name` is
 * reduced to its basename and rejected if it's empty, '.', '..', or contains a
 * NUL — so a caller can pass a user-supplied filename without traversal risk.
 */
export function tenantFile(req, name, opts) {
  const safe = basename(String(name || ''));
  if (!safe || safe === '.' || safe === '..' || safe.includes('\0')) {
    throw new Error('appcrane-tenant: invalid filename');
  }
  return join(tenantStorageDir(req, opts), safe);
}

// ── Per-tenant quota ───────────────────────────────────────────────────────

/** Total bytes used by the tenant (db + storage). Walks the dir tree; O(files). */
export function tenantUsage(req, opts = {}) {
  return dirSize(tenantDir(req, { ...opts, create: false }));
}

function dirSize(path) {
  let entries;
  try {
    entries = readdirSync(path, { withFileTypes: true });
  } catch {
    return 0; // dir doesn't exist yet
  }
  let total = 0;
  for (const e of entries) {
    const p = join(path, e.name);
    if (e.isDirectory()) total += dirSize(p);
    else {
      try { total += statSync(p).size; } catch { /* raced away */ }
    }
  }
  return total;
}

/** Configured per-tenant quota in bytes from APPCRANE_TENANT_QUOTA_BYTES (0/unset = unlimited). */
export function tenantQuotaBytes() {
  const n = Number(process.env.APPCRANE_TENANT_QUOTA_BYTES || 0);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/**
 * Throw a TENANT_QUOTA_EXCEEDED error if the tenant is at/over quota. No-op when
 * no quota is configured. Call before accepting a write in a multitenant app.
 */
export function assertTenantQuota(req, opts) {
  const quota = tenantQuotaBytes();
  if (!quota) return;
  const used = tenantUsage(req, opts);
  if (used >= quota) {
    const err = new Error(`appcrane-tenant: quota exceeded (${used} / ${quota} bytes)`);
    err.code = 'TENANT_QUOTA_EXCEEDED';
    throw err;
  }
}

// ── Only my rows (1.5.0, Postgres) ─────────────────────────────────────────

const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
const quoted = (name, what) => {
  if (typeof name !== 'string' || !IDENT.test(name)) throw new Error(`appcrane-tenant: ${what} must be a plain name (letters, digits, _), got ${JSON.stringify(name)}`);
  return `"${name}"`;
};

/**
 * The SQL that makes Postgres itself return, change and accept only the rows of
 * the person asking. Run it in a migration, once per table; running it again
 * replaces its own rule. A query that forgets its WHERE then shows nothing extra,
 * and one made without asPerson() finds no rows at all.
 *
 *   table       'expenses' or 'schema.expenses'
 *   column      the column that says whose row it is
 *   by          'id' (default): the AppCrane user id. 'email': their e-mail address,
 *               compared in lower case
 *   type        the column's type when by is 'id': 'bigint' (default), 'integer' or 'text'
 *   adminsSeeAll  true: the app's admins and owners (X-AppCrane-Is-Admin) get every row
 *
 * FORCE makes the rule hold for the login that owns the table too, which is what
 * DATABASE_URL is. A superuser is never held by it; AppCrane gives an app none.
 */
export function ownRowsSql(table, { column, by = 'id', type = 'bigint', adminsSeeAll = false } = {}) {
  const t = String(table).split('.');
  if (t.length > 2) throw new Error(`appcrane-tenant: table must be 'name' or 'schema.name', got ${JSON.stringify(table)}`);
  const name = t.map((p) => quoted(p, 'table')).join('.');
  const col = quoted(column, 'column');
  if (!['id', 'email'].includes(by)) throw new Error("appcrane-tenant: by must be 'id' or 'email'");
  if (!['bigint', 'integer', 'text'].includes(type)) throw new Error("appcrane-tenant: type must be 'bigint', 'integer' or 'text'");
  const mine = by === 'email'
    ? `lower(${col}) = NULLIF(current_setting('appcrane.user_email', true), '')`
    : `${col} = NULLIF(current_setting('appcrane.user_id', true), '')::${type}`;
  const rule = [mine, "current_setting('appcrane.all_rows', true) = '1'", ...(adminsSeeAll ? ["current_setting('appcrane.is_admin', true) = '1'"] : [])].join(' OR ');
  return [
    `ALTER TABLE ${name} ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${name} FORCE ROW LEVEL SECURITY;`,
    `DROP POLICY IF EXISTS appcrane_own_rows ON ${name};`,
    `CREATE POLICY appcrane_own_rows ON ${name} USING (${rule}) WITH CHECK (${rule});`,
  ].join('\n');
}

async function inTransaction(pool, settings, fn) {
  const client = await pool.connect();
  let broken;
  try {
    await client.query('BEGIN');
    // Local to this transaction, so a pooled connection never carries one
    // person into the next request.
    for (const [k, v] of Object.entries(settings)) await client.query('SELECT set_config($1, $2, true)', [k, v]);
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (e) { broken = e; }
    throw err;
  } finally {
    client.release(broken);
  }
}

/**
 * Run `fn(client)` in one transaction as the person behind the request. `pool` is
 * a node-postgres Pool. The identity signature is checked first (verifyIdentity,
 * which takes `opts`), so a forged header finds nobody's rows. Use `client` for
 * every query inside: the pool itself is nobody.
 */
export async function asPerson(pool, req, fn, opts) {
  const who = verifyIdentity(req, opts);
  if (!who.userId) throw new Error('appcrane-tenant: the request names no signed-in person');
  return inTransaction(pool, {
    'appcrane.user_id': who.userId,
    'appcrane.user_email': who.email.toLowerCase(),
    'appcrane.is_admin': header(req, 'X-AppCrane-Is-Admin') === '1' ? '1' : '0',
    'appcrane.all_rows': '0',
  }, (client) => fn(client, who));
}

/** Every row, for work no person asked for: a nightly job, a report, a migration that moves rows. */
export function asSystem(pool, fn) {
  return inTransaction(pool, { 'appcrane.all_rows': '1' }, fn);
}
