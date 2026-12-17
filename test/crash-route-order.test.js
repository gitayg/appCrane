// The wake of a sleeping env reaches AppCrane as Caddy's handle_errors rewrite
// to /api/_crashed/..., with no session cookie (Caddy strips it before it
// proxies to an app). Several routers mounted at '/api' install a pathless
// requireAuth that 401s any /api/* request reaching them, so the crash route must
// be registered before the first of them. Registered after them (v2.176.0 to
// v2.177.1) every wake answered 401 and no env ever woke.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const src = readFileSync(join(root, 'server/index.js'), 'utf8');

function routersWithPathlessAuth() {
  const names = [];
  const re = /^import (\w+) from '\.\/routes\/([\w-]+)\.js';$/gm;
  for (const [, name, file] of src.matchAll(re)) {
    let body = '';
    try { body = readFileSync(join(root, 'server/routes', `${file}.js`), 'utf8'); } catch (_) { continue; }
    if (/router\.use\(\s*require(Auth|Admin|PlatformAdmin)\b/.test(body)) names.push(name);
  }
  return names;
}

test('the crash/wake route is registered before every /api router that requires sign-in for all paths', () => {
  const crash = src.indexOf("app.all('/api/_crashed/*splat'");
  assert.ok(crash > 0, 'crash route not found');
  const gated = routersWithPathlessAuth();
  let checked = 0;
  assert.ok(gated.length >= 3, `expected the known pathless-auth routers, found ${gated.join(', ')}`);
  for (const name of gated) {
    const m = new RegExp(`app\\.use\\(\\s*'/api'\\s*,\\s*${name}\\b`).exec(src);
    if (!m) continue;
    checked += 1;
    assert.ok(crash < m.index, `${name} is mounted at ${src.slice(m.index, m.index + 60)} before the crash route`);
  }
  assert.ok(checked >= 2, `only ${checked} pathless-auth routers are mounted at the bare '/api'`);
});

test('the wake answer may be framed where the app may, not refused by X-Frame-Options', async () => {
  process.env.CRANE_DOMAIN = 'crane.example.com';
  const { frameLikeApp } = await import('../server/services/sleepWakeHandler.js');
  const db = { prepare: () => ({ get: () => undefined }) };
  const headers = { 'X-Frame-Options': 'SAMEORIGIN' };
  const res = { removeHeader: (k) => { delete headers[k]; }, set: (k, v) => { headers[k] = v; return res; } };
  frameLikeApp(db, { frame_ancestors: null }, res);
  assert.equal(headers['X-Frame-Options'], undefined);
  assert.match(headers['Content-Security-Policy'], /^frame-ancestors .*https:\/\/crane\.example\.com/);

  const h2 = { 'X-Frame-Options': 'SAMEORIGIN' };
  const r2 = { removeHeader: (k) => { delete h2[k]; }, set: (k, v) => { h2[k] = v; return r2; } };
  frameLikeApp(db, { frame_ancestors: "'none'" }, r2);
  assert.equal(h2['Content-Security-Policy'], "frame-ancestors 'none'", 'an app that may be framed nowhere stays so');
});
