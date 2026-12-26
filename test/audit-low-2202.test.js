import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Sign-out ends the session behind the cookie too; a first password needs a
// fresh session and is mailed; an app host stays its app's while it is not
// running.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-audit-low-'));
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();

const api = express();
api.use(express.json());
api.use('/api/identity', (await import('../server/routes/identity.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.close(); rmSync(process.env.DATA_DIR, { recursive: true, force: true }); });
const BASE = `http://127.0.0.1:${server.address().port}/api/identity`;
const post = (path, { body, ...headers } = {}) => fetch(`${BASE}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body || {}) });

let n = 0;
function signedIn(age = '0 minutes') {
  const i = ++n;
  const id = Number(db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES (?,?,'user',1,'human')").run(`u${i}`, `u${i}@t.test`).lastInsertRowid);
  const token = `session-${i}`;
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now','+1 day'))").run(id, hashApiKey(token));
  db.prepare("UPDATE identity_sessions SET created_at = datetime('now', ?) WHERE token_hash = ?").run(`-${age}`, hashApiKey(token));
  return { id, token };
}
const alive = (t) => !!db.prepare('SELECT 1 FROM identity_sessions WHERE token_hash = ?').get(hashApiKey(t));

test('sign-out with only the cookie ends the session, and the app sessions made from it', async () => {
  for (const path of ['/logout', '/logout-beacon']) {
    const { id, token } = signedIn();
    db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at, scope, parent_token_hash) VALUES (?, ?, datetime('now','+1 day'), 'app', ?)").run(id, hashApiKey(`app-${token}`), hashApiKey(token));
    const r = await post(path, { Cookie: `cc_token=${token}` });
    assert.ok(r.ok, path);
    assert.equal(alive(token), false, `${path} left the session of the cookie alive`);
    assert.equal(alive(`app-${token}`), false, `${path} left its app session alive`);
    assert.match(r.headers.get('set-cookie') || '', /cc_token=;/, `${path} did not clear the cookie`);
  }
});

test('sign-out ends both the token sent and the cookie, and nobody else\'s session', async () => {
  const [a, b, other] = [signedIn(), signedIn(), signedIn()];
  await post('/logout', { Authorization: `Bearer ${a.token}`, Cookie: `cc_token=${b.token}` });
  assert.deepEqual([alive(a.token), alive(b.token), alive(other.token)], [false, false, true]);
  const c = signedIn();
  await post('/logout-beacon', { body: { token: c.token } });
  assert.equal(alive(c.token), false);
  assert.equal((await (await post('/logout')).json()).message, 'No token provided');
});

test('with app isolation on, another host cannot sign someone out with their cookie', async () => {
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('app_isolation_domain', 'apps.test.local')").run();
  try {
    const { token } = signedIn();
    const Cookie = `__Host-cc_token=${token}`;
    await post('/logout', { Cookie, 'Sec-Fetch-Site': 'same-site' });
    assert.equal(alive(token), true);
    await post('/logout', { Cookie, 'Sec-Fetch-Site': 'same-origin' });
    assert.equal(alive(token), false);
  } finally { db.prepare("DELETE FROM settings WHERE key = 'app_isolation_domain'").run(); }
});

test('a first password needs a session confirmed lately, and its owner is told', async () => {
  const old = signedIn('3 hours');
  const refused = await post('/set-password', { Authorization: `Bearer ${old.token}`, body: { password: 'a long enough password' } });
  assert.equal((await refused.json()).error.code, 'STEP_UP_REQUIRED');
  const fresh = signedIn();
  const mails = () => db.prepare("SELECT COUNT(*) AS n FROM email_queue WHERE subject LIKE '%password was set%'").get().n;
  const before = mails();
  assert.equal((await post('/set-password', { Authorization: `Bearer ${fresh.token}`, body: { password: 'a long enough password' } })).status, 200);
  assert.equal(mails(), before + 1);
});

test('the address of an app that is not running cannot be answered by another app\'s domain', async () => {
  const mk = (slug, slot, domain) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,domain) VALUES (?,?,?,'managed',?)").run(slug, slug, slot, domain).lastInsertRowid);
  mk('payroll', 1, null);
  const id = mk('other', 2, 'payroll.apps.test.local');
  db.prepare("INSERT INTO deployments (app_id, env, version, status) VALUES (?, 'production', '1', 'live')").run(id);
  const { generateCaddyfile } = await import('../server/services/caddy.js');
  assert.match(generateCaddyfile(), /^payroll\.apps\.test\.local \{/m, 'without isolation it is an ordinary domain');
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('app_isolation_domain', 'apps.test.local')").run();
  assert.doesNotMatch(generateCaddyfile(), /^payroll\.apps\.test\.local \{/m);
});

test('a restore into a running app unpacks inside a confined container', async () => {
  const { extractIntoLiveData } = await import('../server/services/copyAppData.js');
  const calls = [];
  await extractIntoLiveData({ archive: '/b/x.tar.gz', to: '/apps/a/data' }, { exec: async (_c, args) => { calls.push(args); return {}; } });
  const run = calls.find((a) => a[0] === 'run');
  assert.ok(run.includes('type=bind,source=/b/x.tar.gz,target=/from,readonly'));
  assert.ok(run.includes('type=bind,source=/apps/a/data,target=/to'));
  assert.equal(run[run.indexOf('--network') + 1], 'none');
  assert.equal(run[run.indexOf('--cap-drop') + 1], 'ALL');
  assert.equal(run.at(-1), 'tar -xzf /from -C /to');
});
