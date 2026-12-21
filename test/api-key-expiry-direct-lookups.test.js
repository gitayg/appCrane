import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// Routes that look a user up by users.api_key_hash themselves, not through
// requireAuth, must refuse a key past its api_key_expires_at the moment it
// expires, not only once the sweep (SWEEP_MS) has moved its hash aside.
// Each case presents a key whose date has passed but whose hash is still live
// (the sweep has not run), and the same route with an in-date key as control.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-keyexp-direct-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.CRANE_DOMAIN;
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { isExpiredHash } = await import('../server/services/apiKeyExpiry.js');

initDb();
const db = getDb();

function mkUser({ expired }) {
  const key = generateApiKey('dhk_user');
  const tag = randomBytes(3).toString('hex');
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,'user',?,1,'human')")
    .run(`u${tag}`, `u${tag}@t.test`, hashApiKey(key)).lastInsertRowid;
  // Migration 136's triggers stamp the expiry on insert; set it explicitly.
  db.prepare(`UPDATE users SET api_key_expires_at = datetime('now', ?) WHERE id = ?`).run(expired ? '-1 hour' : '+30 days', id);
  return { id, key };
}

const app = express();
app.use(express.json());
app.use('/api/identity', (await import('../server/routes/identity.js')).default);
app.use('/api/enhancements', (await import('../server/routes/enhancements.js')).default);
app.use('/api/ask', (await import('../server/routes/ask.js')).default);
app.use('/api/plan', (await import('../server/routes/plan.js')).default);
app.use('/api/coder', (await import('../server/routes/coder.js')).default);
app.use('/api', (await import('../server/routes/me.js')).default);
app.use(errorHandler);
const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); });

// [name, method, path, how the key is sent]
const CASES = [
  ['enhancements POST /', 'POST', '/api/enhancements', 'header'],
  ['enhancements POST /:id/delete', 'POST', '/api/enhancements/999999/delete', 'header'],
  ['enhancements GET /:id/comments', 'GET', '/api/enhancements/999999/comments', 'header'],
  ['coder GET /models', 'GET', '/api/coder/models', 'header'],
  ['me GET /me', 'GET', '/api/me', 'header'],
  ['me GET /directory', 'GET', '/api/directory', 'header'],
  ['me GET /me/claude-token', 'GET', '/api/me/claude-token', 'header'],
  ['plan GET /job/:id (X-API-Key)', 'GET', '/api/plan/job/x', 'header'],
  ['plan GET /job/:id (Bearer)', 'GET', '/api/plan/job/x', 'bearer'],
  ['ask GET /jobs (X-API-Key)', 'GET', '/api/ask/jobs', 'header'],
  ['ask GET /jobs (Bearer)', 'GET', '/api/ask/jobs', 'bearer'],
  ['identity GET /verify', 'GET', '/api/identity/verify', 'header'],
  ['identity POST /set-password', 'POST', '/api/identity/set-password', 'header'],
];

async function call(method, path, how, key) {
  const headers = { 'Content-Type': 'application/json', ...(how === 'bearer' ? { Authorization: `Bearer ${key}` } : { 'X-API-Key': key }) };
  const res = await fetch(BASE + path, { method, headers, redirect: 'manual', ...(method === 'POST' && { body: '{}' }) });
  let body = null;
  try { body = await res.json(); } catch (_) {}
  return { status: res.status, code: body?.error?.code ?? body?.code ?? null };
}

for (const [name, method, path, how] of CASES) {
  test(`${name}: an in-date key gets past authentication`, async () => {
    const { key } = mkUser({ expired: false });
    const r = await call(method, path, how, key);
    assert.notEqual(r.status, 401, `in-date key refused: ${JSON.stringify(r)}`);
  });

  test(`${name}: a key past its date that the sweep has not moved yet is refused`, async () => {
    const { id, key } = mkUser({ expired: true });
    assert.equal(isExpiredHash(db.prepare('SELECT api_key_hash FROM users WHERE id = ?').get(id).api_key_hash), false);
    const r = await call(method, path, how, key);
    assert.equal(r.status, 401, `expired key accepted: ${JSON.stringify(r)}`);
    assert.equal(r.code, 'API_KEY_EXPIRED');
    // Refusing it also moves it aside now, as requireAuth does.
    assert.equal(isExpiredHash(db.prepare('SELECT api_key_hash FROM users WHERE id = ?').get(id).api_key_hash), true);
  });
}
