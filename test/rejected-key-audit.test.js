import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// A credential that is presented and refused by requireAuth (middleware/auth.js)
// leaves a 'login-failed' audit row naming the method and the reason, never the
// key, the token or its hash. A request with no credential at all writes none.
// A bot repeating a bad key writes one row per minute per network (and per key
// id when the key is known); the next row carries how many were folded into it.
// Driven over real HTTP; the answer to the caller is unchanged.

const DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-rejected-key-audit-'));
process.env.DATA_DIR = DATA_DIR;
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { requireAuth } = await import('../server/middleware/auth.js');
const audit = await import('../server/middleware/audit.js');
const stuffing = await import('../server/services/signinRisk/stuffing.js');
const config = await import('../server/services/signinRisk/config.js');
initDb();
const db = getDb();
config.writePolicy(db, { stuffing_accounts: 1000 }, null);

const httpApp = express();
httpApp.set('trust proxy', true);
httpApp.use(express.json());
httpApp.get('/api/apps', requireAuth, (req, res) => res.json({ ok: true }));
httpApp.post('/api/mcp', requireAuth, (req, res) => res.json({ ok: true }));
httpApp.use(errorHandler);
const server = await new Promise((r) => { const s = httpApp.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); rmSync(DATA_DIR, { recursive: true, force: true }); });

let ipSeq = 0;
const nextIp = () => `10.77.${++ipSeq}.9`;

function mkUser({ active = 1 } = {}) {
  const key = generateApiKey('dhk_user');
  const tag = randomBytes(3).toString('hex');
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,'user',?,?,'human')")
    .run(`u${tag}`, `u${tag}@t.test`, hashApiKey(key), active).lastInsertRowid;
  return { id, key };
}
function mkMcpKey(userId, { revoked = false } = {}) {
  const key = generateApiKey('dhk_mcp');
  const id = db.prepare(`INSERT INTO user_mcp_keys (user_id, key_hash, label, revoked_at) VALUES (?, ?, 'k', ${revoked ? "datetime('now')" : 'NULL'})`)
    .run(userId, hashApiKey(key)).lastInsertRowid;
  return { id, key };
}

async function call(path, headers, ip = nextIp()) {
  const res = await fetch(`${BASE}${path}`, {
    method: path === '/api/mcp' ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip, ...headers },
    body: path === '/api/mcp' ? '{}' : undefined,
  });
  return { status: res.status, body: await res.json() };
}

let mark = 0;
beforeEach(() => {
  mark = db.prepare('SELECT COALESCE(MAX(id), 0) AS m FROM audit_log').get().m;
  audit._resetLoginAuditDedupeForTests();
  stuffing._resetStuffingForTests();
});
const failedRows = () => db.prepare("SELECT * FROM audit_log WHERE action = 'login-failed' AND id > ? ORDER BY id").all(mark)
  .map((r) => ({ ...r, d: JSON.parse(r.detail) }));
function assertNoSecret(rows, secret) {
  for (const r of rows) {
    assert.ok(!r.detail.includes(secret), `detail leaks the credential: ${r.detail}`);
    assert.ok(!r.detail.includes(hashApiKey(secret)), `detail leaks the credential hash: ${r.detail}`);
    assert.ok(!r.detail.includes(secret.slice(0, 14)), `detail leaks a key prefix: ${r.detail}`);
  }
}

test('no credential at all: 401 unchanged and no audit row', async () => {
  const r = await call('/api/apps', {});
  assert.equal(r.status, 401);
  assert.equal(r.body.error.code, 'UNAUTHORIZED');
  assert.deepEqual(failedRows(), []);
});

test('unknown user API key: 401 unchanged, one login-failed row (api_key, unknown_key)', async () => {
  const key = generateApiKey('dhk_user');
  const ip = nextIp();
  const r = await call('/api/apps', { 'X-API-Key': key }, ip);
  assert.equal(r.status, 401);
  assert.equal(r.body.error.code, 'UNAUTHORIZED');
  assert.equal(r.body.error.message, 'Invalid API key');
  const rows = failedRows();
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].user_id, null);
  assert.equal(rows[0].d.method, 'api_key');
  assert.equal(rows[0].d.reason, 'unknown_key');
  assert.equal(rows[0].d.ip, ip);
  assertNoSecret(rows, key);
});

test('unknown MCP key: one row (mcp_key, unknown_key)', async () => {
  const key = generateApiKey('dhk_mcp');
  const r = await call('/api/mcp', { 'X-API-Key': key });
  assert.equal(r.status, 401);
  assert.equal(r.body.error.code, 'UNAUTHORIZED');
  const rows = failedRows();
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].d.method, 'mcp_key');
  assert.equal(rows[0].d.reason, 'unknown_key');
  assertNoSecret(rows, key);
});

test('revoked MCP key: row names the owner and the key id, reason revoked', async () => {
  const u = mkUser();
  const k = mkMcpKey(u.id, { revoked: true });
  const r = await call('/api/mcp', { 'X-API-Key': k.key });
  assert.equal(r.status, 401);
  assert.equal(r.body.error.code, 'UNAUTHORIZED');
  const rows = failedRows();
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].user_id, u.id);
  assert.equal(rows[0].d.method, 'mcp_key');
  assert.equal(rows[0].d.reason, 'revoked');
  assert.equal(rows[0].d.key_id, k.id);
  assertNoSecret(rows, k.key);
});

test('MCP key on a REST path: 403 unchanged, reason wrong_scope', async () => {
  const u = mkUser();
  const k = mkMcpKey(u.id);
  const r = await call('/api/apps', { 'X-API-Key': k.key });
  assert.equal(r.status, 403);
  assert.equal(r.body.error.code, 'KEY_SCOPE_RESTRICTED');
  const rows = failedRows();
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].user_id, u.id);
  assert.equal(rows[0].d.reason, 'wrong_scope');
  assert.equal(rows[0].d.key_id, k.id);
  assertNoSecret(rows, k.key);
});

test('expired user API key: 401 unchanged, reason expired', async () => {
  const u = mkUser();
  db.prepare("UPDATE users SET api_key_expires_at = datetime('now','-1 day') WHERE id = ?").run(u.id);
  const r = await call('/api/apps', { 'X-API-Key': u.key });
  assert.equal(r.status, 401);
  assert.equal(r.body.error.code, 'API_KEY_EXPIRED');
  const rows = failedRows();
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].user_id, u.id);
  assert.equal(rows[0].d.method, 'api_key');
  assert.equal(rows[0].d.reason, 'expired');
  assertNoSecret(rows, u.key);
});

test('deactivated account with its own key: 403 unchanged, reason deactivated', async () => {
  const u = mkUser({ active: 0 });
  const r = await call('/api/apps', { 'X-API-Key': u.key });
  assert.equal(r.status, 403);
  assert.equal(r.body.error.code, 'DEACTIVATED');
  const rows = failedRows();
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].user_id, u.id);
  assert.equal(rows[0].d.reason, 'deactivated');
});

test('unknown OAuth access token and unknown session bearer each leave a row', async () => {
  const tok = `dhk_oat_${randomBytes(24).toString('base64url')}`;
  const a = await call('/api/mcp', { Authorization: `Bearer ${tok}` });
  assert.equal(a.status, 401);
  assert.equal(a.body.error.code, 'UNAUTHORIZED');
  const sess = randomBytes(32).toString('hex');
  const b = await call('/api/apps', { Authorization: `Bearer ${sess}` });
  assert.equal(b.status, 401);
  assert.equal(b.body.error.message, 'Invalid or expired session');
  const rows = failedRows();
  assert.equal(rows.length, 2, JSON.stringify(rows));
  assert.equal(rows[0].d.method, 'oauth_token');
  assert.equal(rows[0].d.reason, 'unknown_or_expired');
  assert.equal(rows[1].d.method, 'session');
  assert.equal(rows[1].d.reason, 'unknown_or_expired');
  assertNoSecret([rows[0]], tok);
  assertNoSecret([rows[1]], sess);
});

test('a bad credential that succeeds is not audited: a valid key writes no login-failed row', async () => {
  const u = mkUser();
  const r = await call('/api/apps', { 'X-API-Key': u.key });
  assert.equal(r.status, 200);
  assert.deepEqual(failedRows(), []);
});

test('flood: 40 bad keys from one network write one row; the next window carries the suppressed count', async () => {
  const ip = '10.99.1.5';
  for (let i = 0; i < 40; i++) {
    const r = await call('/api/apps', { 'X-API-Key': generateApiKey('dhk_user') }, i % 2 ? ip : '10.99.1.6');
    assert.equal(r.status, 401);
  }
  let rows = failedRows();
  assert.equal(rows.length, 1, `one row per network per minute, got ${rows.length}`);
  const other = await call('/api/apps', { 'X-API-Key': generateApiKey('dhk_user') }, '10.98.1.5');
  assert.equal(other.status, 401);
  assert.equal(failedRows().length, 2, 'another network gets its own row');

  const realNow = Date.now;
  Date.now = () => realNow() + 61_000;
  try {
    await call('/api/apps', { 'X-API-Key': generateApiKey('dhk_user') }, ip);
  } finally { Date.now = realNow; }
  rows = failedRows();
  assert.equal(rows.length, 3, JSON.stringify(rows));
  assert.equal(rows[2].d.suppressed_since_last, 39);
});
