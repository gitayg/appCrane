import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, readdirSync, readFileSync, statSync } from 'fs';
import { tmpdir } from 'os';
import { join, relative } from 'path';

// requireAppAccess / requireAppUser used to put the apps row on req.app. Express
// keeps its own application handle there, and its request getters (req.query,
// req.ip, req.protocol, req.secure, req.hostname, req.subdomains) read settings
// through this.app.get(), so every one of them threw "this.app.get is not a
// function" downstream of either middleware. The row now lives on req.appRow.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-app-row-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();

const APP = db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch) VALUES ('aaa','aaa',14300,'github','main')").run().lastInsertRowid;
const key = generateApiKey('dhk_user');
const USER = db.prepare("INSERT INTO users (name,email,role,active,api_key_hash) VALUES ('m','m@t.test','user',1,?)").run(hashApiKey(key)).lastInsertRowid;
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(APP, USER);
db.prepare("INSERT INTO metrics_history (app_id, env, cpu_percent, mem_mb, recorded_at) VALUES (?, 'sandbox', 1, 2, datetime('now', '-3 hours'))").run(APP);

const { requireAuth, requireAppAccess, requireAppUser } = await import('../server/middleware/auth.js');
const appsRoutes = (await import('../server/routes/apps.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');

const getters = (req, res) => res.json({
  row: req.appRow?.slug ?? null,
  express: typeof req.app?.get === 'function',
  query: req.query,
  ip: typeof req.ip,
  protocol: req.protocol,
  secure: req.secure,
  hostname: req.hostname,
});

const a = express();
a.use(express.json());
a.get('/probe/access/:slug', requireAuth, requireAppAccess, getters);
a.get('/probe/user/:slug', requireAuth, requireAppUser, getters);
a.use('/api/apps', appsRoutes);
a.use(errorHandler);
const server = await new Promise((r) => { const s = a.listen(0, '127.0.0.1', () => r(s)); });
after(async () => {
  server.closeAllConnections?.(); server.close();
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
});
const BASE = `http://127.0.0.1:${server.address().port}`;
const get = async (path) => {
  const r = await fetch(`${BASE}${path}`, { headers: { 'x-api-key': key } });
  const text = await r.text();
  return { status: r.status, text, json: (() => { try { return JSON.parse(text); } catch (_) { return null; } })() };
};

for (const mw of ['access', 'user']) {
  test(`Express request getters work behind requireApp${mw === 'access' ? 'Access' : 'User'}`, async () => {
    const r = await get(`/probe/${mw}/aaa?x=1&y=two`);
    assert.equal(r.status, 200, r.text);
    assert.deepEqual(r.json, {
      row: 'aaa', express: true, query: { x: '1', y: 'two' },
      ip: 'string', protocol: 'http', secure: false, hostname: '127.0.0.1',
    });
  });
}

test('GET /api/apps/:slug/metrics honours ?hours and ?env', async () => {
  const wide = await get('/api/apps/aaa/metrics?hours=4&env=sandbox');
  assert.equal(wide.status, 200, wide.text);
  assert.equal(wide.json.hours, 4);
  assert.equal(wide.json.metrics.length, 1);
  const narrow = await get('/api/apps/aaa/metrics?hours=2');
  assert.equal(narrow.status, 200, narrow.text);
  assert.equal(narrow.json.hours, 2);
  assert.equal(narrow.json.metrics.length, 0);
});

test('no server code reads or assigns req.app as the apps row', () => {
  const server = join(import.meta.dirname, '..', 'server');
  const hits = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules') continue;
      const p = join(dir, name);
      if (statSync(p).isDirectory()) { walk(p); continue; }
      if (!p.endsWith('.js')) continue;
      readFileSync(p, 'utf8').split('\n').forEach((line, i) => {
        if (/^\s*(\/\/|\*|\/\*)/.test(line)) return; // comments may name the old pattern
        if (/\breq\.app\b(?!Row)/.test(line)) hits.push(`${relative(server, p)}:${i + 1}: ${line.trim()}`);
      });
    }
  };
  walk(server);
  assert.deepEqual(hits, []);
});
