import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import http from 'http';
import { mkdtempSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';
import Database from 'better-sqlite3';

// HMAC keys under 112 bits and the OpenSSL FIPS provider (fipsinstall
// -pedantic, hmac-key-check): length rules, the named errors at verify time,
// and the "rotate before enabling FIPS" report. Outside FIPS the provider's
// refusal is simulated by a createHmac that throws what Node 24 throws
// (ERR_OSSL_INVALID_KEY_LENGTH, measured); with crypto.getFips() === 1 nothing
// is simulated and the same tests run against the real provider.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-fips-hmac-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.CRANE_DOMAIN = 'crane.example.test';

const REAL_FIPS = crypto.getFips() === 1;
const realCreateHmac = crypto.createHmac;
if (!REAL_FIPS) {
  crypto.createHmac = (alg, key, ...rest) => {
    const n = Buffer.isBuffer(key) ? key.length : Buffer.byteLength(String(key), 'utf8');
    if (n < 14) throw Object.assign(new Error('error:1C800069:Provider routines::invalid key length'), { code: 'ERR_OSSL_INVALID_KEY_LENGTH' });
    return realCreateHmac(alg, key, ...rest);
  };
}

const hk = await import('../server/services/hmacKeys.js');
const { shortHmacKeys, warnShortHmacKeysAtStartup } = await import('../server/services/fipsShortKeys.js');
const fips = await import('../server/services/fipsMode.js');
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { encrypt } = await import('../server/services/encryption.js');
const { getNextSlot } = await import('../server/services/portAllocator.js');
const { default: webhooksRouter } = await import('../server/routes/webhooks.js');
const { default: ghWebhookRouter, rawWebhookBody } = await import('../server/routes/githubAppWebhook.js');
const ghApp = await import('../server/services/githubApp.js');
const tasks = await import('../server/services/tasksWebhook.js');
const s3 = await import('../server/services/s3.js');

const SHORT = 'short-13-byte';
const LONG = crypto.randomBytes(32).toString('hex');
assert.equal(Buffer.byteLength(SHORT), 13);

const gh = { patched: [] };
const ghApi = http.createServer((req, res) => {
  let b = '';
  req.on('data', (c) => { b += c; });
  req.on('end', () => {
    if (req.method === 'PATCH' && req.url === '/app/hook/config') {
      const body = JSON.parse(b);
      gh.patched.push(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ url: body.url, content_type: body.content_type }));
    }
    res.writeHead(404); res.end('{}');
  });
});
await new Promise((r) => ghApi.listen(0, '127.0.0.1', r));
process.env.APPCRANE_GITHUB_API_BASE = `http://127.0.0.1:${ghApi.address().port}`;

const web = express();
web.use('/api/github-app/webhook', rawWebhookBody);
web.use(express.json());
web.use('/api/webhooks', webhooksRouter);
web.use('/api/github-app/webhook', ghWebhookRouter);
const server = await new Promise((r) => { const s = web.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;

after(() => {
  crypto.createHmac = realCreateHmac;
  server.closeAllConnections?.();
  server.close();
  ghApi.close();
  try { rmSync(ROOT, { recursive: true, force: true }); } catch (_) {}
});

let seq = 0;
function appWithWebhook(secret) {
  const slug = `fh-${++seq}`;
  const appId = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES (?, ?, ?, 'managed', 'main')").run(slug, slug, getNextSlot(db)).lastInsertRowid);
  const token = crypto.randomBytes(16).toString('hex');
  db.prepare('INSERT INTO webhook_configs (app_id, token, secret) VALUES (?, ?, ?)').run(appId, token, secret);
  return { appId, slug, token, secret };
}

function sign(secret, raw) {
  return 'sha256=' + crypto.createHmac('sha256', secret).update(raw).digest('hex');
}

test('the provider premise: a 13-byte HMAC key is refused, 14 bytes is accepted', () => {
  assert.throws(() => crypto.createHmac('sha256', 'a'.repeat(13)), (e) => hk.isFipsKeyLengthError(e));
  assert.equal(crypto.createHmac('sha256', 'a'.repeat(14)).update('x').digest('hex').length, 64);
  if (REAL_FIPS) assert.throws(() => realCreateHmac('sha256', Buffer.alloc(13)), { code: 'ERR_OSSL_INVALID_KEY_LENGTH' });
});

test('length rules: generated secrets are 32 bytes; stored ones are kept from 16 characters', () => {
  const g = hk.generateHmacSecret();
  assert.match(g, /^[0-9a-f]{64}$/);
  assert.equal(Buffer.from(g, 'hex').length, 32);
  assert.equal(hk.hmacSecretLongEnough('x'.repeat(15)), false);
  assert.equal(hk.hmacSecretLongEnough('x'.repeat(16)), true);
  assert.equal(hk.hmacSecretLongEnough(null), false);
  assert.equal(hk.hmacKeyBytes('é'), 2);
  assert.equal(hk.hmacKeyBytes(Buffer.alloc(5)), 5);
});

test('every place AppCrane creates a webhook secret creates 32 random bytes', () => {
  for (const f of ['server/routes/apps.js', 'server/services/mcpTools.js', 'server/services/reconcile.js']) {
    const src = readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
    const lines = src.split('\n').filter((l) => /const webhookSecret = /.test(l));
    assert.ok(lines.length > 0, f);
    for (const l of lines) assert.match(l, /crypto\.randomBytes\(32\)\.toString\('hex'\)/, `${f}: ${l.trim()}`);
  }
});

test('S3 secret: any length outside FIPS; under FIPS refused when "AWS4" + secret is under 14 bytes', () => {
  assert.equal(hk.assertS3SecretUsable('abc', { fipsActive: false }), 'abc');
  assert.throws(() => hk.assertS3SecretUsable('x'.repeat(9), { fipsActive: true }), (e) => e.code === 'S3_SECRET_TOO_SHORT_FOR_FIPS' && e.status === 400 && /112 bits/.test(e.message));
  assert.equal(hk.assertS3SecretUsable('x'.repeat(10), { fipsActive: true }), 'x'.repeat(10));
});

test('push webhook with a short stored secret: 409 WEBHOOK_SECRET_TOO_SHORT_FOR_FIPS, logged as a delivery; a 32-byte secret verifies', async () => {
  const shortHook = appWithWebhook(SHORT);
  const raw = JSON.stringify({ ref: 'refs/heads/other' });
  const r = await fetch(`${BASE}/api/webhooks/${shortHook.token}`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-github-event': 'push', 'x-hub-signature-256': `sha256=${'0'.repeat(64)}` }, body: raw,
  });
  const body = await r.json();
  assert.equal(r.status, 409);
  assert.equal(body.code, 'WEBHOOK_SECRET_TOO_SHORT_FOR_FIPS');
  assert.match(body.error, /112 bits/);
  assert.match(body.fix, /32-byte/);
  assert.match(body.fix, /press "Rotate secret"/);
  assert.ok(!JSON.stringify(body).includes(SHORT));
  const row = db.prepare('SELECT sig_valid, action_taken FROM webhook_deliveries WHERE app_id = ? ORDER BY id DESC LIMIT 1').get(shortHook.appId);
  assert.deepEqual({ ...row }, { sig_valid: 0, action_taken: 'secret_too_short_for_fips' });

  const longHook = appWithWebhook(LONG);
  const ok = await fetch(`${BASE}/api/webhooks/${longHook.token}`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-github-event': 'ping', 'x-hub-signature-256': sign(LONG, raw) }, body: raw,
  });
  assert.equal(ok.status, 200);
  assert.match((await ok.json()).message, /Ignored event: ping/);
  const bad = await fetch(`${BASE}/api/webhooks/${longHook.token}`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-github-event': 'ping', 'x-hub-signature-256': `sha256=${'0'.repeat(64)}` }, body: raw,
  });
  assert.equal(bad.status, 401);
});

const { privateKey: PEM } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });

test('GitHub App webhook with a short stored secret: 409 named error; syncing the webhook replaces it with 32 bytes, which verifies', async () => {
  ghApp.saveAppConfig({ id: 4242, slug: 'fips-test-app', pem: PEM, webhook_secret: SHORT }, null, { webhookActive: true });
  const raw = Buffer.from(JSON.stringify({ zen: 'x' }));
  const hdr = { 'content-type': 'application/json', 'x-github-event': 'ping', 'x-github-delivery': 'd-1' };
  const r = await fetch(`${BASE}/api/github-app/webhook`, { method: 'POST', headers: { ...hdr, 'x-hub-signature-256': `sha256=${'0'.repeat(64)}` }, body: raw });
  const body = await r.json();
  assert.equal(r.status, 409);
  assert.equal(body.code, 'WEBHOOK_SECRET_TOO_SHORT_FOR_FIPS');
  assert.match(body.fix, /Send webhook settings to GitHub/);

  assert.equal(shortHmacKeys(db).items.filter((i) => i.kind === 'github-app-webhook').length, 1);
  const synced = await ghApp.syncWebhookConfig();
  assert.equal(synced.secret_generated, true);
  const sent = gh.patched.at(-1).secret;
  assert.match(sent, /^[0-9a-f]{64}$/);
  assert.equal(ghApp.getWebhookSecret(), sent);
  assert.equal(shortHmacKeys(db).items.filter((i) => i.kind === 'github-app-webhook').length, 0);

  const ok = await fetch(`${BASE}/api/github-app/webhook`, { method: 'POST', headers: { ...hdr, 'x-github-delivery': 'd-2', 'x-hub-signature-256': sign(sent, raw) }, body: raw });
  assert.notEqual(ok.status, 409);
  assert.notEqual(ok.status, 401);
  const again = await ghApp.syncWebhookConfig();
  assert.equal(again.secret_generated, false);
  assert.equal(gh.patched.at(-1).secret, sent);
});

test('tasks webhook with a short service token: not sent, last_status service_token_too_short_for_fips', async () => {
  const a = appWithWebhook(LONG);
  db.prepare('UPDATE apps SET service_token_encrypted = ? WHERE id = ?').run(encrypt(SHORT), a.appId);
  const posts = [];
  tasks.configureTaskWebhooks({ post: async (url, o) => { posts.push(o); return { ok: true, status: 200 }; }, delays: [] });
  db.prepare("INSERT INTO task_app_settings (app_id, webhook_url, consecutive_failures, updated_at) VALUES (?, 'https://hooks.example.test/x', 0, ?)").run(a.appId, new Date().toISOString());
  db.pragma('foreign_keys = OFF');
  const evId = Number(db.prepare("INSERT INTO task_events (task_id, app_id, kind, via, created_at) VALUES ('t-1', ?, 'status', 'dashboard', ?)").run(a.appId, new Date().toISOString()).lastInsertRowid);
  db.pragma('foreign_keys = ON');
  assert.equal(tasks.queueTaskWebhook(evId), true);
  await tasks.drainTaskWebhooks();
  assert.equal(posts.length, 0);
  assert.equal(tasks.getWebhook(a.appId).last_status, 'service_token_too_short_for_fips');

  db.prepare('UPDATE apps SET service_token_encrypted = ? WHERE id = ?').run(encrypt(LONG), a.appId);
  assert.equal(tasks.queueTaskWebhook(evId), true);
  await tasks.drainTaskWebhooks();
  assert.equal(posts.length, 1);
  assert.match(posts[0].headers['X-AppCrane-Signature'], /^sha256=[0-9a-f]{64}$/);
});

test('S3 signing with a secret the provider refuses: S3_SECRET_TOO_SHORT_FOR_FIPS', () => {
  const conn = { bucket: 'b', region: 'us-east-1', accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'x'.repeat(9) };
  assert.throws(() => s3.signRequest({ conn, method: 'GET', payloadHash: 'UNSIGNED-PAYLOAD' }), (e) => e.code === 'S3_SECRET_TOO_SHORT_FOR_FIPS' && e.status === 409);
  const ok = s3.signRequest({ conn: { ...conn, secretAccessKey: 'x'.repeat(10) }, method: 'GET', payloadHash: 'UNSIGNED-PAYLOAD' });
  assert.match(ok.headers.authorization, /Signature=[0-9a-f]{64}$/);
});

test('short-key report: every kind found, nothing secret returned; missing tables are empty', () => {
  const m = new Database(':memory:');
  m.exec(`CREATE TABLE apps (id INTEGER PRIMARY KEY, slug TEXT, service_token_encrypted TEXT);
    CREATE TABLE webhook_configs (app_id INTEGER, token TEXT, secret TEXT);
    CREATE TABLE github_app_config (id INTEGER PRIMARY KEY, webhook_secret_enc TEXT);
    CREATE TABLE app_identity_secrets (app_id INTEGER, env TEXT, secret_encrypted TEXT);
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE siem_sinks (id INTEGER PRIMARY KEY, name TEXT, type TEXT, secrets_enc TEXT);
    CREATE TABLE users (id INTEGER PRIMARY KEY, password_hash TEXT);`);
  m.prepare("INSERT INTO apps (id, slug, service_token_encrypted) VALUES (1, 'shorty', ?), (2, 'longy', ?), (3, 'broken', 'not-ciphertext')").run(encrypt(SHORT), encrypt(LONG));
  m.prepare('INSERT INTO webhook_configs (app_id, token, secret) VALUES (1, ?, ?), (2, ?, ?)').run('t1', SHORT, 't2', LONG);
  m.prepare('INSERT INTO github_app_config (id, webhook_secret_enc) VALUES (1, ?)').run(encrypt(SHORT));
  m.prepare("INSERT INTO app_identity_secrets VALUES (1, 'sandbox', ?), (2, 'production', ?)").run(encrypt(SHORT), encrypt(LONG));
  m.prepare("INSERT INTO settings (key, value) VALUES ('backup_s3_secret_enc', ?)").run(encrypt('x'.repeat(9)));
  m.prepare("INSERT INTO siem_sinks (name, type, secrets_enc) VALUES ('archive', 's3', ?), ('ok', 's3', ?), ('web', 'https', ?)")
    .run(encrypt(JSON.stringify({ secret_access_key: 'abc' })), encrypt(JSON.stringify({ secret_access_key: 'x'.repeat(10) })), encrypt(JSON.stringify({ token: 'a' })));
  const r = shortHmacKeys(m);
  assert.deepEqual(r.items.map((i) => [i.kind, i.app ?? i.sink ?? null, i.env ?? null]), [
    ['app-webhook', 'shorty', null],
    ['github-app-webhook', null, null],
    ['app-service-token', 'shorty', null],
    ['app-identity-secret', 'shorty', 'sandbox'],
    ['backup-s3-secret', null, null],
    ['siem-s3-secret', 'archive', null],
  ]);
  assert.equal(r.count, 6);
  assert.equal(r.unreadable, 1);
  for (const i of r.items) assert.ok(i.fix.length > 10, i.kind);
  assert.match(r.items.find((i) => i.kind === 'app-webhook').fix, /^"Rotate secret"/);
  const text = JSON.stringify(r);
  for (const s of [SHORT, 'xxxxxxxxx', '"abc"']) assert.ok(!text.includes(s), s);
  assert.deepEqual(shortHmacKeys(new Database(':memory:')), { count: 0, unreadable: 0, items: [] });

  const warned = [];
  const log = { warn: (m2) => warned.push(m2) };
  assert.equal(warnShortHmacKeysAtStartup(m, { mode: 'off', log }), null);
  assert.equal(warned.length, 0);
  warnShortHmacKeysAtStartup(m, { mode: 'require', log });
  assert.equal(warned.length, 1);
  assert.match(warned[0], /6 stored HMAC key\(s\).*app-webhook: 1.*siem-s3-secret: 1/);
  assert.ok(!warned[0].includes(SHORT));

  const s = fips.cryptoStatus(m, { env: { APPCRANE_FIPS: 'prefer' }, getFips: () => 1, check: () => ({ ok: true, md5Available: false, checks: [] }), kernel: () => ({ state: 'enabled', detail: '' }) });
  assert.equal(s.shortHmacKeys.count, 6);
  assert.match(s.warnings.find((w) => w.id === 'short-hmac-keys').detail, /^Rotate before enabling FIPS: 6 /);
  assert.ok(!JSON.stringify(s).includes(SHORT));
});

test('saving an S3 secret: kept as before outside FIPS; refused by name under the FIPS provider before anything is written', async () => {
  const backup = await import('../server/services/backupScheduler.js');
  // SIEM sinks are AppCrane Pro (audit_streams): checked only where the overlay is installed.
  const { proInstalled } = await import('./pro-overlay.js');
  const siem = proInstalled('audit_streams') ? await import('../server/services/siem/store.js') : null;
  const sink = (secret) => ({ name: 'arch', type: 's3', config: { bucket: 'audit-archive', region: 'us-east-1', access_key_id: 'AKIDEXAMPLE' }, secrets: { secret_access_key: secret } });
  const stored = () => db.prepare("SELECT value FROM settings WHERE key = 'backup_s3_secret_enc'").get()?.value || null;
  if (!REAL_FIPS) {
    backup.setBackupConfig({ bucket: 'b', access_key_id: 'AKIDEXAMPLE', secret_access_key: 'x'.repeat(9) }, null);
    assert.equal(backup.getBackupConfig().has_secret, true);
    if (siem) assert.ok(siem.validateSink(sink('abc')).secrets_enc);
    return;
  }
  backup.setBackupConfig({ bucket: 'b', access_key_id: 'AKIDEXAMPLE', secret_access_key: 'x'.repeat(10) }, null);
  const before = stored();
  assert.throws(() => backup.setBackupConfig({ bucket: 'other', secret_access_key: 'x'.repeat(9) }, null), { code: 'S3_SECRET_TOO_SHORT_FOR_FIPS' });
  assert.equal(stored(), before);
  assert.equal(backup.getBackupConfig().bucket, 'b');
  if (!siem) return;
  assert.throws(() => siem.validateSink(sink('abc')), { code: 'S3_SECRET_TOO_SHORT_FOR_FIPS' });
  assert.ok(siem.validateSink(sink('x'.repeat(10))).secrets_enc);
});
