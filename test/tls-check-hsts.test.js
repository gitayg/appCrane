import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// HSTS preloading binds browsers, not Let's Encrypt's HTTP-01 validator, so a
// preloaded domain (every .dev name) gets its certificate over ACME like any
// other. /api/server/tls-check once raised HSTS_PRELOADED_ACME on every
// preloaded domain, a red banner telling admins to give up ACME while their
// certificate worked (cloud.appcrane.dev, 2026-12-19). It now fires only when
// the HTTPS probe fails.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-tlshsts-'));
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const KEY = generateApiKey('dhk_admin');
getDb().prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('A','a@x.io','platform_admin',?,1,'human')")
  .run(hashApiKey(KEY));

let httpsWorks = true;
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  const u = String(url);
  if (u.startsWith('https://hstspreload.org/')) return { ok: true, status: 200, json: async () => ({ status: 'preloaded' }) };
  if (u.startsWith('https://crane.test.local/')) return { ok: httpsWorks, status: httpsWorks ? 200 : 502 };
  return realFetch(url, init);
};
after(() => { globalThis.fetch = realFetch; });

const monitoring = (await import('../server/routes/monitoring.js')).default;
const app = express();
app.use(express.json());
app.use('/api', monitoring);
const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); });
const BASE = `http://127.0.0.1:${server.address().port}`;
const check = () => fetch(`${BASE}/api/server/tls-check?refresh=1`, { headers: { 'X-API-Key': KEY } }).then((r) => r.json());
const codes = (b) => b.warnings.map((w) => w.code);

test('a preloaded domain whose HTTPS works gets no HSTS warning', async () => {
  httpsWorks = true;
  const body = await check();
  assert.equal(body.hsts_preloaded, true);
  assert.equal(body.cert_valid, true);
  assert.deepEqual(codes(body), []);
});

test('a preloaded domain whose HTTPS fails is warned, with advice to keep ACME working', async () => {
  httpsWorks = false;
  const body = await check();
  assert.equal(body.cert_valid, false);
  assert.deepEqual(codes(body), ['HSTS_PRELOADED_ACME']);
  assert.match(body.warnings[0].message, /ports 80 and 443/);
});
