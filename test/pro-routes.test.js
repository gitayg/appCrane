import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// /api/pro (server/routes/pro.js): platform admin only, step-up on writes, a
// licence is checked before it is stored, the audit row and the status never
// carry the licence text, and the generic settings route cannot write it.
// Also the Settings card's wiring to these routes.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-pro-routes-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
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
const settingsRoutes = (await import('../server/routes/settings.js')).default;

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const PUB = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64');
const ID = installId(ROOT);
function sign(over = {}) {
  const bytes = Buffer.from(JSON.stringify({ licensee: 'Example Co', install_id: ID, features: ['egress', 'coder'], issued_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z', ...over }));
  return `appcrane-pro-1.${bytes.toString('base64url')}.${crypto.sign(null, bytes, privateKey).toString('base64url')}`;
}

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

const app = express();
app.use(express.json());
app.use('/api/pro', proRoutes);
app.use('/api/settings', settingsRoutes);
app.use(errorHandler);
const listener = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${listener.address().port}`;

after(() => { listener.close(); pro._setProForTests(null); rmSync(ROOT, { recursive: true, force: true }); });

async function call(token, method, path, body) {
  const r = await fetch(`${BASE}${path}`, { method, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) { /* not json */ }
  return { status: r.status, body: json, text };
}
const stored = () => db.prepare("SELECT value FROM settings WHERE key = 'pro_licence'").get()?.value ?? null;
const audits = (action) => db.prepare('SELECT * FROM audit_log WHERE action = ? ORDER BY id').all(action);

beforeEach(async () => {
  pro._setProForTests({ publicKeys: [PUB] });
  db.prepare("DELETE FROM settings WHERE key = 'pro_licence'").run();
  await pro.loadPro();
});

test('a non-admin is refused every route', async () => {
  const t = session(USER);
  for (const [m, p, b] of [['GET', '/api/pro'], ['PUT', '/api/pro/licence', { licence: sign() }], ['DELETE', '/api/pro/licence']]) {
    const r = await call(t, m, p, b);
    assert.equal(r.status, 403, `${m} ${p}: ${r.status}`);
  }
  assert.equal(stored(), null);
});

test('writes need a fresh sign-in (step-up)', async () => {
  const stale = session(ADMIN, 30);
  const put = await call(stale, 'PUT', '/api/pro/licence', { licence: sign() });
  assert.equal(put.status, 401);
  assert.equal(put.body?.error?.code, 'STEP_UP_REQUIRED');
  assert.equal(stored(), null);
  db.prepare("INSERT INTO settings (key, value) VALUES ('pro_licence', 'keep-me')").run();
  const del = await call(stale, 'DELETE', '/api/pro/licence');
  assert.equal(del.status, 401);
  assert.equal(del.body?.error?.code, 'STEP_UP_REQUIRED');
  assert.equal(stored(), 'keep-me');
  assert.equal((await call(stale, 'GET', '/api/pro')).status, 200, 'reading needs no step-up');
});

test('a valid licence is saved, audited without its text, and reported; GET never returns the text', async () => {
  const fresh = session(ADMIN);
  const text = sign();
  const r = await call(fresh, 'PUT', '/api/pro/licence', { licence: `  ${text}\n` });
  assert.equal(r.status, 200, r.text);
  assert.equal(stored(), text);
  assert.equal(r.body.licence.valid, true);
  assert.equal(r.body.licence.licensee, 'Example Co');
  assert.deepEqual(r.body.licence.features, ['egress', 'coder']);
  assert.equal(r.body.features.egress.licensed, true);
  assert.equal(r.body.features.gvisor.licensed, false);
  assert.equal(r.body.install_id, ID);
  assert.equal(r.body.enforced, false);
  const [row] = audits('pro-licence-set').slice(-1);
  assert.ok(row, 'audit row written');
  assert.equal(row.user_id, ADMIN);
  assert.deepEqual(JSON.parse(row.detail), { licensee: 'Example Co', features: ['egress', 'coder'], expires_at: '2099-01-01T00:00:00Z' });
  const sig = text.split('.')[2];
  assert.ok(!row.detail.includes(sig) && !row.detail.includes(text.split('.')[1]), 'the audit row has no part of the text');
  const g = await call(fresh, 'GET', '/api/pro');
  assert.equal(g.status, 200);
  assert.ok(!g.text.includes(sig) && !g.text.includes(text.split('.')[1]), 'GET carries no part of the text');
  assert.ok(!r.text.includes(sig), 'the PUT answer carries no part of the text');
});

test('a 5 KB licence wrapped by an e-mail client (CRLF every 76 chars) is accepted and stays valid', async () => {
  const fresh = session(ADMIN);
  const text = sign({ licensee: `Example Co ${'x'.repeat(3400)}` });
  const wrapped = text.match(/.{1,76}/g).join('\r\n');
  const body = JSON.stringify({ licence: wrapped });
  assert.ok(body.length > 5 * 1024, `body is ${body.length} bytes`);
  const r = await call(fresh, 'PUT', '/api/pro/licence', { licence: wrapped });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.licence.valid, true, r.body.licence.reason);
  await pro.loadPro();
  assert.equal((await call(fresh, 'GET', '/api/pro')).body.licence.valid, true, 'the stored wrapped text verifies on reload');
});

test('an invalid licence is refused with the reason and the working one is kept', async () => {
  const fresh = session(ADMIN);
  const good = sign();
  assert.equal((await call(fresh, 'PUT', '/api/pro/licence', { licence: good })).status, 200);
  const before = audits('pro-licence-set').length;
  for (const bad of [good.slice(0, -3) + 'AAA', sign({ install_id: 'another-server' }), sign({ expires_at: '2026-01-02T00:00:00Z' }), 'appcrane-pro-1.x', '']) {
    const r = await call(fresh, 'PUT', '/api/pro/licence', { licence: bad });
    assert.equal(r.status, 400, `${bad.slice(0, 30)}: ${r.status}`);
    assert.ok(['INVALID_LICENCE', 'VALIDATION'].includes(r.body?.error?.code));
    assert.equal(stored(), good, 'the working licence is unchanged');
  }
  const r = await call(fresh, 'PUT', '/api/pro/licence', { licence: sign({ install_id: 'another-server' }) });
  assert.match(r.body.error.message, /different server/);
  assert.equal(audits('pro-licence-set').length, before, 'a refused licence is not audited as set');
  assert.equal((await call(fresh, 'GET', '/api/pro')).body.licence.valid, true);
});

test('DELETE removes the licence and is audited', async () => {
  const fresh = session(ADMIN);
  await call(fresh, 'PUT', '/api/pro/licence', { licence: sign() });
  const r = await call(fresh, 'DELETE', '/api/pro/licence');
  assert.equal(r.status, 200);
  assert.equal(stored(), null);
  assert.equal(r.body.licence.present, false);
  const [row] = audits('pro-licence-removed').slice(-1);
  assert.deepEqual(JSON.parse(row.detail), { had_licence: true });
});

test('the generic settings route cannot write or read pro_licence', async () => {
  const fresh = session(ADMIN);
  const r = await call(fresh, 'PUT', '/api/settings/pro_licence', { value: sign() });
  assert.equal(r.status, 403);
  assert.match(r.body.error.message, /PUT \/api\/pro\/licence/);
  assert.equal(stored(), null);
  await call(fresh, 'PUT', '/api/pro/licence', { licence: sign() });
  const g = await call(fresh, 'GET', '/api/settings/pro_licence');
  assert.equal(g.status, 403);
  const all = await call(fresh, 'GET', '/api/settings');
  assert.equal(all.status, 200);
  assert.equal(all.body.settings.pro_licence, undefined);
});

// ── Settings card wiring ────────────────────────────────────────────────────

const web = (p) => readFileSync(new URL(`../studio-web/src/${p}`, import.meta.url), 'utf8');
const card = web('components/pro/ProCard.tsx');
const settingsPage = web('pages/Settings.tsx');
const routeSrc = readFileSync(new URL('../server/routes/pro.js', import.meta.url), 'utf8');

test('the card is on the platform-admin Security tab', () => {
  assert.match(settingsPage, /import \{ ProCard \} from '\.\.\/components\/pro\/ProCard'/);
  assert.match(settingsPage, /panel\('security', <><ProCard \/>/);
});

test('the card calls the routes the server serves, through adminApi (step-up aware)', () => {
  assert.match(routeSrc, /router\.get\('\/', \.\.\.guard,/);
  assert.match(routeSrc, /router\.put\('\/licence', \.\.\.guard, requireStepUp\('security_settings'\)/);
  assert.match(routeSrc, /router\.delete\('\/licence', \.\.\.guard, requireStepUp\('security_settings'\)/);
  assert.match(card, /adminApi\.get<Status>\('\/api\/pro'\)/);
  assert.match(card, /adminApi\.put<Status>\('\/api\/pro\/licence', \{ licence: text\.trim\(\) \}\)/);
  assert.match(card, /adminApi\.del<Status>\('\/api\/pro\/licence'\)/);
  assert.match(card, /adminApi\.post<[^>]+>\('\/api\/pro\/trial'/);
  assert.match(card, /LICENCE_CONTACT_URL/);
  assert.match(web('components/pro/appsLimit.ts'), /https:\/\/appcrane\.dev\/contact\.html#pro-licence/);
});

test('the card reads the fields the status returns', () => {
  for (const f of ['install_id', 'licensee', 'expires_at', 'in_grace', 'trial', 'apps', 'count', 'unlimited']) {
    assert.match(card, new RegExp(`\\b${f}\\b`), f);
  }
});
