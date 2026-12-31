import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// Upgrade from the licence card (services/licenceRequest.js) against a local
// stand-in for the licence service.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-licreq-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'silent';
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { installId } = await import('../server/services/installCheckin.js');
const pro = await import('../server/pro/index.js');
const { checkLicenceRequest } = await import('../server/services/licenceRequest.js');
const ID = installId(ROOT);
const pair = () => { const k = crypto.generateKeyPairSync('ed25519'); return { key: k.privateKey, pub: k.publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64') }; };
const main = pair(); const trial = pair();
const sign = (over = {}, key = main.key) => {
  const b = Buffer.from(JSON.stringify({ licensee: 'Example Co', install_id: ID, features: [], issued_at: new Date().toISOString(), expires_at: new Date(Date.now() + 20 * 864e5).toISOString(), ...over }));
  return `appcrane-pro-1.${b.toString('base64url')}.${crypto.sign(null, b, key).toString('base64url')}`;
};

let asked, polled, askStatus, answer;
const svc = http.createServer((req, res) => {
  let data = ''; req.on('data', (c) => { data += c; });
  req.on('end', () => {
    const say = (s, b) => { res.writeHead(s, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (req.url === '/v1/licence/request') { asked.push(JSON.parse(data)); return say(askStatus, askStatus === 202 ? { status: 'pending', confirm: true } : { error: 'too many today' }); }
    polled.push(req.headers.authorization);
    return say(200, answer);
  });
});
await new Promise((r) => svc.listen(0, '127.0.0.1', r));
process.env.APPCRANE_LICENCE_URL = `http://127.0.0.1:${svc.address().port}`;
const app = express();
app.use(express.json());
app.use('/api/pro', (await import('../server/routes/pro.js')).default);
app.use('/api/settings', (await import('../server/routes/settings.js')).default);
app.use(errorHandler);
const web = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
after(() => { web.closeAllConnections(); web.close(); svc.closeAllConnections(); svc.close(); delete process.env.APPCRANE_LICENCE_URL; pro._setProForTests(null); rmSync(ROOT, { recursive: true, force: true }); });

function person(role, ageMin = 0) {
  const n = crypto.randomBytes(4).toString('hex');
  const id = db.prepare("INSERT INTO users (name,email,username,role,api_key_hash,active,kind) VALUES (?,?,?,?,?,1,'human')").run(n, `${n}@t.test`, n, role, hashApiKey(n)).lastInsertRowid;
  const token = crypto.randomBytes(24).toString('base64url');
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at, created_at) VALUES (?, ?, datetime('now', '+1 day'), datetime('now', ?))").run(id, hashApiKey(token), `-${ageMin} minutes`);
  return token;
}
const ADMIN = person('platform_admin'); const USER = person('user'); const STALE = person('platform_admin', 600);
const call = async (who, method, path, body) => {
  const r = await fetch(`http://127.0.0.1:${web.address().port}${path}`, { method, headers: { 'content-type': 'application/json', authorization: `Bearer ${who}` }, ...(body && { body: JSON.stringify(body) }) });
  const text = await r.text();
  return { status: r.status, text, body: JSON.parse(text) };
};
const FORM = { company: 'Example Co', email: 'buyer@example.com', plan: 'pro', billing: 'yearly' };
const ask = (who = ADMIN, over = {}) => call(who, 'POST', '/api/pro/licence-request', { ...FORM, ...over });
const stored = (key) => db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value;
beforeEach(async () => {
  pro._setProForTests({ publicKeys: [main.pub], trialKeys: [trial.pub] });
  db.prepare("DELETE FROM settings WHERE key LIKE 'pro_licence%'").run();
  await pro.loadPro();
  asked = []; polled = []; askStatus = 202; answer = { status: 'pending' };
});

test('request, wait, approve: the licence turns on by itself', async () => {
  const r = await ask();
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.request.status, 'pending');
  const token = JSON.parse(stored('pro_licence_request')).token;
  assert.ok(!r.text.includes(token), 'the token stays on the server');
  assert.deepEqual([asked[0].install_id, asked[0].company, asked[0].plan], [ID, 'Example Co', 'pro']);
  assert.equal(asked[0].pickup_hash, crypto.createHash('sha256').update(token).digest('hex'));
  assert.ok(!JSON.stringify(asked).includes(token), 'only its hash was sent');
  assert.equal((await ask()).status, 409, 'one at a time');

  assert.equal(await checkLicenceRequest(), 'pending');
  assert.equal(polled[0], `Bearer ${token}`);
  answer = { status: 'approved', licence: sign({ max_apps: 25 }) };
  let told = 0;
  assert.equal(await checkLicenceRequest({ onInstalled: () => { told++; } }), 'installed');
  assert.equal(told, 1);
  const now = (await call(ADMIN, 'GET', '/api/pro')).body;
  assert.deepEqual([now.licence.valid, now.licence.licensee, now.apps.limit, now.request], [true, 'Example Co', 25, null]);
  assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'pro-licence-set' AND detail LIKE '%licence request%'").get());
  const before = polled.length;
  assert.equal(await checkLicenceRequest(), 'none');
  assert.equal(polled.length, before, 'no calls when nothing is waiting');
});

test('a licence the owner did not sign for this server is never stored', async () => {
  await ask();
  const bad = { trial: sign({ trial: true }, trial.key), 'another key': sign({}, pair().key), 'another server': sign({ install_id: 'ZZZdEfGhIjKlMnOpQrStUv' }), nothing: undefined };
  for (const [name, licence] of Object.entries(bad)) {
    answer = { status: 'approved', licence };
    assert.equal((await call(ADMIN, 'POST', '/api/pro/licence-request/check')).body.result, 'refused', name);
    assert.equal(stored('pro_licence'), undefined, name);
  }
});

test('the card asks to open the e-mailed link until the service says it was', async () => {
  assert.equal((await ask()).body.request.confirm, true);
  answer = { status: 'pending', confirm: true };
  assert.equal((await call(ADMIN, 'POST', '/api/pro/licence-request/check')).body.request.confirm, true);
  answer = { status: 'pending' };
  assert.equal((await call(ADMIN, 'POST', '/api/pro/licence-request/check')).body.request.confirm, false);
  answer = { status: 'expired' };
  const r = (await call(ADMIN, 'POST', '/api/pro/licence-request/check')).body;
  assert.deepEqual([r.result, r.request.status, r.request.confirm], ['expired', 'expired', false]);
  assert.equal((await ask()).status, 200, 'a new one may follow');
});

test('declined, cancelled, replaced by a pasted key, and given up', async () => {
  await ask(); answer = { status: 'declined' };
  assert.equal((await call(ADMIN, 'POST', '/api/pro/licence-request/check')).body.request.status, 'declined');
  assert.equal((await ask()).status, 200, 'a new one may follow');
  assert.equal((await call(ADMIN, 'DELETE', '/api/pro/licence-request')).body.request, null);
  answer = { status: 'approved', licence: sign() };
  assert.equal(await checkLicenceRequest(), 'none');
  assert.equal(stored('pro_licence'), undefined, 'a cancelled request installs nothing');
  await ask();
  assert.equal((await call(ADMIN, 'PUT', '/api/pro/licence', { licence: sign({ licensee: 'Pasted' }) })).body.request, null);
  await call(ADMIN, 'DELETE', '/api/pro/licence');
  await ask();
  assert.equal(await checkLicenceRequest({ now: Date.now() + 61 * 864e5 }), 'expired');
});

test('who may ask, what is refused, and what the settings API hides', async () => {
  assert.equal((await ask(USER)).status, 403);
  assert.equal((await call(USER, 'POST', '/api/pro/licence-request/check')).status, 403);
  assert.equal((await ask(STALE)).body.error.code, 'STEP_UP_REQUIRED');
  for (const over of [{ company: '' }, { email: 'x' }, { plan: 'free' }, { billing: 'never' }, { note: 'x'.repeat(501) }]) assert.equal((await ask(ADMIN, over)).status, 400, JSON.stringify(over));
  assert.equal(asked.length, 0);
  askStatus = 429;
  const r = await ask();
  assert.deepEqual([r.status, r.body.error.message], [400, 'too many today']);
  askStatus = 503;
  assert.equal((await ask()).status, 502);
  assert.equal(stored('pro_licence_request'), undefined, 'a refused request is not kept');
  askStatus = 202; await ask();
  const token = JSON.parse(stored('pro_licence_request')).token;
  for (const p of ['/api/settings', '/api/settings/pro_licence_request']) assert.ok(!(await call(ADMIN, 'GET', p)).text.includes(token), p);
});
