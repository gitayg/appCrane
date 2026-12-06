import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// GET /api/pro (apps + licence.trial), GET /api/pro/apps-limit (any signed-in
// user) and POST /api/pro/trial (platform admin, step-up), against a local
// stand-in for the trial issuer set through APPCRANE_TRIAL_URL.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-pro-trial-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.APPCRANE_PRO_DIR;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { installId } = await import('../server/services/installCheckin.js');
const pro = await import('../server/pro/index.js');
const proRoutes = (await import('../server/routes/pro.js')).default;

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const TPUB = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64');
const ID = installId(ROOT);
const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

function mkUser(role) {
  const tag = crypto.randomBytes(4).toString('hex');
  return Number(db.prepare("INSERT INTO users (name, email, username, role, api_key_hash, active, kind) VALUES (?, ?, ?, ?, ?, 1, 'human')")
    .run(`u${tag}`, `u${tag}@t.test`, `u${tag}`, role, hashApiKey(crypto.randomBytes(16).toString('hex'))).lastInsertRowid);
}
function session(userId, ageMin = 0) {
  const token = crypto.randomBytes(24).toString('base64url');
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '+1 day'))").run(userId, hashApiKey(token));
  db.prepare(`UPDATE identity_sessions SET created_at = datetime('now', '-${ageMin} minutes') WHERE token_hash = ?`).run(hashApiKey(token));
  return token;
}
const ADMIN = mkUser('platform_admin');
const USER = mkUser('user');
for (let i = 1; i <= 4; i++) db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES (?, ?, ?, 'github', 'main')").run(`a${i}`, `a${i}`, 100 + i);

// The trial issuer stand-in: answers whatever `next` says and records requests.
let next = { status: 202, body: { status: 'queued' } };
const received = [];
const issuer = http.createServer((req, res) => {
  let data = '';
  req.on('data', (c) => { data += c; });
  req.on('end', () => {
    received.push({ method: req.method, url: req.url, type: req.headers['content-type'], body: data });
    if (next.hang) return;
    res.writeHead(next.status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(next.body));
  });
});
await new Promise((r) => issuer.listen(0, '127.0.0.1', r));
process.env.APPCRANE_TRIAL_URL = `http://127.0.0.1:${issuer.address().port}/v1/trial`;

const app = express();
app.use(express.json());
app.use('/api/pro', proRoutes);
app.use(errorHandler);
const listener = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${listener.address().port}`;

after(() => {
  listener.close();
  issuer.closeAllConnections?.();
  issuer.close();
  delete process.env.APPCRANE_TRIAL_URL;
  pro._setProForTests(null);
  rmSync(ROOT, { recursive: true, force: true });
});

async function call(token, method, path, body) {
  const r = await fetch(`${BASE}${path}`, { method, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) { /* not json */ }
  return { status: r.status, body: json, text };
}

beforeEach(async () => {
  pro._setProForTests({ trialKeys: [TPUB] });
  db.prepare("DELETE FROM settings WHERE key = 'pro_licence'").run();
  await pro.loadPro();
  received.length = 0;
  next = { status: 202, body: { status: 'queued' } };
});

test('GET /api/pro/apps-limit answers any signed-in user with the limit only', async () => {
  const r = await call(session(USER), 'GET', '/api/pro/apps-limit');
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body, { count: 4, limit: 5, unlimited: false, source: 'free', near_limit: true, at_limit: false });
  const anon = await fetch(`${BASE}/api/pro/apps-limit`);
  assert.equal(anon.status, 401);
});

test('GET /api/pro carries apps and licence.trial', async () => {
  const now = Date.now();
  const bytes = Buffer.from(JSON.stringify({ licensee: 'Trial Co', install_id: ID, features: [], trial: true, issued_at: new Date(now - 86400000).toISOString(), expires_at: new Date(now + 29 * 86400000).toISOString() }));
  db.prepare("INSERT INTO settings (key, value) VALUES ('pro_licence', ?)").run(`appcrane-pro-1.${bytes.toString('base64url')}.${crypto.sign(null, bytes, privateKey).toString('base64url')}`);
  await pro.loadPro();
  const r = await call(session(ADMIN), 'GET', '/api/pro');
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.licence.valid, true, r.body.licence.reason);
  assert.equal(r.body.licence.trial, true);
  assert.deepEqual(r.body.apps, { count: 4, limit: null, unlimited: true, source: 'trial', near_limit: false, at_limit: false });
  assert.equal((await call(session(USER), 'GET', '/api/pro')).status, 403, 'GET /api/pro stays platform admin');
});

test('POST /api/pro/trial: platform admin with a fresh sign-in; posts install_id, email, version; 202 -> sent', async () => {
  assert.equal((await call(session(USER), 'POST', '/api/pro/trial', { email: 'a@example.com' })).status, 403);
  const stale = await call(session(ADMIN, 30), 'POST', '/api/pro/trial', { email: 'a@example.com' });
  assert.equal(stale.status, 401);
  assert.equal(stale.body.error.code, 'STEP_UP_REQUIRED');
  assert.equal(received.length, 0, 'nothing reached the issuer');
  const r = await call(session(ADMIN), 'POST', '/api/pro/trial', { email: ' a@example.com ' });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body, { status: 'sent', email: 'a@example.com' });
  assert.equal(received.length, 1);
  assert.equal(received[0].method, 'POST');
  assert.equal(received[0].url, '/v1/trial');
  assert.match(received[0].type, /application\/json/);
  assert.deepEqual(JSON.parse(received[0].body), { install_id: ID, email: 'a@example.com', version: VERSION });
});

test('POST /api/pro/trial validates the email before calling the issuer', async () => {
  const t = session(ADMIN);
  for (const email of [undefined, '', 'no-at-sign', 'a@b', 'a b@example.com', 'x'.repeat(250) + '@example.com', 42]) {
    const r = await call(t, 'POST', '/api/pro/trial', { email });
    assert.equal(r.status, 400, `${email}: ${r.text}`);
    assert.equal(r.body.error.code, 'VALIDATION');
  }
  assert.equal(received.length, 0);
});

test('POST /api/pro/trial relays the issuer\'s 4xx message', async () => {
  next = { status: 409, body: { error: { message: 'This install already had a trial.' } } };
  const r = await call(session(ADMIN), 'POST', '/api/pro/trial', { email: 'a@example.com' });
  assert.equal(r.status, 400, r.text);
  assert.equal(r.body.error.code, 'TRIAL_REFUSED');
  assert.equal(r.body.error.message, 'This install already had a trial.');
  assert.equal(r.body.error.issuer_status, 409);
  next = { status: 429, body: { error: 'Too many requests, try later.' } };
  const r2 = await call(session(ADMIN), 'POST', '/api/pro/trial', { email: 'a@example.com' });
  assert.equal(r2.body.error.message, 'Too many requests, try later.');
});

test('POST /api/pro/trial: an issuer 5xx or no issuer answers 502 pointing at the contact form', async () => {
  next = { status: 500, body: { error: 'boom' } };
  const r = await call(session(ADMIN), 'POST', '/api/pro/trial', { email: 'a@example.com' });
  assert.equal(r.status, 502, r.text);
  assert.equal(r.body.error.code, 'TRIAL_UNAVAILABLE');
  assert.match(r.body.error.message, /contact form instead: https:\/\/appcrane\.dev\/contact\.html#pro-licence/);

  const saved = process.env.APPCRANE_TRIAL_URL;
  const dead = http.createServer();
  await new Promise((res) => dead.listen(0, '127.0.0.1', res));
  const port = dead.address().port;
  await new Promise((res) => dead.close(res));
  process.env.APPCRANE_TRIAL_URL = `http://127.0.0.1:${port}/v1/trial`;
  try {
    const n = await call(session(ADMIN), 'POST', '/api/pro/trial', { email: 'a@example.com' });
    assert.equal(n.status, 502, n.text);
    assert.equal(n.body.error.code, 'TRIAL_UNAVAILABLE');
    assert.match(n.body.error.message, /could not be reached\. Request a licence key with the contact form instead/);
  } finally {
    process.env.APPCRANE_TRIAL_URL = saved;
  }
});
