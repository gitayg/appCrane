import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// requireAppUser: assignment is authoritative for every role (v2.39.0).
//
// Since the Manage page closed to app admins and members, assignment alone is no
// longer enough: only an owner or a platform admin passes, and a platform admin
// who is not assigned is added as a member, with an audit row, on the way in.
//
// This gate covers the app's own data and secrets — env vars (including the
// ?reveal=true plaintext dump), backup/restore/copy-data, health config,
// notifications and webhooks — as distinct from platform administration.
//
// platform_admin used to return early with no assignment check at all. Combined
// with the session cookie reaching app containers, one lifted admin session read
// the DECRYPTED env vars of every app on the box. It also contradicted the rule
// envVars.js states at the top of its own file: "assigned app users only —
// admins are explicitly NOT granted access to env-var values".
//
// Second bug fixed here: the `admin` branch used to sit BEFORE the assignment
// lookup, so an admin who did exactly what the error message said — assign
// themselves — remained blocked. The advice was unreachable.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-authz-'));
process.env.ENCRYPTION_KEY = 'a'.repeat(64);

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();

const appId = db.prepare(
  'INSERT INTO apps (name,slug,slot,source_type,auth_mode,branch) VALUES (?,?,?,?,?,?)'
).run('Secrets', 'secrets', 1, 'managed', 'forward_auth', 'main').lastInsertRowid;

let seq = 0;
function mkUser(role) {
  const n = ++seq;
  return db.prepare(
    'INSERT INTO users (name,email,role,active,api_key_hash) VALUES (?,?,?,1,?)'
  ).run(`u${n}`, `u${n}@t.test`, role, `hash${n}`).lastInsertRowid;
}
const assign = (uid, appRole = 'user') =>
  db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(appId, uid, appRole);
const roleOf = (uid) => db.prepare('SELECT app_role FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(appId, uid)?.app_role ?? null;
const autoAdds = (uid) => db.prepare("SELECT detail FROM audit_log WHERE app_id = ? AND user_id = ? AND action = 'app-set-role'").all(appId, uid).map((r) => JSON.parse(r.detail));

const { requireAppUser } = await import('../server/middleware/auth.js');
const { ensureAppMembership } = await import('../server/services/platformAdminAccess.js');

/** Run the middleware and report what it did: 'allowed' or the error code. */
function attempt(userId, role) {
  const req = { params: { slug: 'secrets' }, user: { id: userId, role } };
  let outcome = null;
  requireAppUser(req, {}, (err) => { outcome = err ? (err.code || err.message) : 'allowed'; });
  return outcome;
}

test('an UNASSIGNED platform_admin is added as a member, once and audited, before reaching app data and secrets', () => {
  // The regression that matters: 'allowed' with no membership and no audit row,
  // as before v2.39.0, is silent access to every app's plaintext env vars.
  const uid = mkUser('platform_admin');
  assert.equal(attempt(uid, 'platform_admin'), 'allowed');
  assert.equal(roleOf(uid), 'user');
  assert.equal(attempt(uid, 'platform_admin'), 'allowed');
  const rows = autoAdds(uid);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].via, 'platform-admin-auto');
});

test('an ASSIGNED platform_admin is allowed — the guardrail is not a lockout', () => {
  const uid = mkUser('platform_admin');
  assign(uid);
  assert.equal(attempt(uid, 'platform_admin'), 'allowed');
  assert.deepEqual(autoAdds(uid), [], 'already a member: nothing to add');
});

// The global 'admin' tier was retired (migration 105) and the DB refuses it,
// so these hold a user row with a leftover 'admin' in memory. It must behave
// exactly like a plain user: never added automatically, and its app role decides.
test('an UNASSIGNED leftover admin role is refused like a plain user', () => {
  const uid = mkUser('user');
  assert.equal(attempt(uid, 'admin'), 'FORBIDDEN');
  assert.equal(roleOf(uid), null);
});

test('an ASSIGNED leftover admin role is judged by its app role: refused as a member, allowed as owner', () => {
  const uid = mkUser('user');
  assign(uid);
  assert.equal(attempt(uid, 'admin'), 'OWNER_ONLY');
  const own = mkUser('user');
  assign(own, 'owner');
  assert.equal(attempt(own, 'admin'), 'allowed');
});

test('an unassigned ordinary user is refused, and told so plainly', () => {
  const uid = mkUser('user');
  assert.equal(attempt(uid, 'user'), 'FORBIDDEN');
  assert.equal(roleOf(uid), null);
});

test('an assigned member or app admin is refused; the owner is allowed', () => {
  for (const [appRole, want] of [['user', 'OWNER_ONLY'], ['admin', 'OWNER_ONLY'], ['owner', 'allowed']]) {
    const uid = mkUser('user');
    assign(uid, appRole);
    assert.equal(attempt(uid, 'user'), want, appRole);
  }
});

test('no role short-circuits ahead of the assignment lookup', () => {
  // Guards the SHAPE of the fix, not just its outcomes. If someone reinstates an
  // early `if (role === 'platform_admin') return next()`, the outcome tests above
  // still catch it — but this states the invariant directly: every role reaches
  // the same app_users query, in ensureAppMembership.
  const roleCheck = /role === '(admin|platform_admin)'|isAdmin\(/g;
  const auth = readFileSync('server/middleware/auth.js', 'utf8');
  const from = auth.indexOf('function requireAssignedAppUser');
  assert.ok(from > 0 && requireAppUser.toString().includes('return requireAssignedAppUser('), 'requireAppUser no longer goes through requireAssignedAppUser');
  const gate = auth.slice(from, auth.indexOf('\n}\n', from));
  assert.match(gate, /if \(ensureAppMembership\(req\.user, app\)\) return next\(\);/);
  assert.doesNotMatch(gate, roleCheck);
  const src = ensureAppMembership.toString();
  const lookup = src.indexOf('app_users');
  const roleChecks = [...src.matchAll(roleCheck)].map(m => m.index);
  assert.ok(lookup > 0, 'ensureAppMembership no longer queries app_users');
  assert.ok(roleChecks.length > 0, 'the platform-admin check is gone, or this pattern no longer finds it');
  for (const idx of roleChecks) {
    assert.ok(idx > lookup,
      'a role check runs BEFORE the assignment lookup');
  }
});

test('an unknown app still 404s rather than leaking through the gate', () => {
  const uid = mkUser('platform_admin');
  const req = { params: { slug: 'does-not-exist' }, user: { id: uid, role: 'platform_admin' } };
  let code = null;
  requireAppUser(req, {}, (err) => { code = err?.code ?? 'allowed'; });
  assert.equal(code, 'NOT_FOUND');
});
