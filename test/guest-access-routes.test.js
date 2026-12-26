import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'child_process';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';
import net from 'net';
import crypto from 'crypto';
import Database from 'better-sqlite3';
import { checkRouteAuthz } from '../scripts/check-route-authz.mjs';

// A guest's session on the real server, tried on EVERY route AppCrane has: the
// answer must be the one a visitor who is not signed in gets. A route added
// tomorrow is covered the day it is added, since the list is read from the code.

const REPO = fileURLToPath(new URL('..', import.meta.url));
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const GUEST = `guest_${crypto.randomBytes(16).toString('hex')}`;
let child, base, dataDir;

const freePort = () => new Promise((resolve) => {
  const s = net.createServer();
  s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
});

before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), 'crane-guest-routes-'));
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, ['server/index.js'], {
    cwd: REPO,
    env: { ...process.env, DATA_DIR: dataDir, PORT: String(port), HOST: '127.0.0.1', ENCRYPTION_KEY: 'c'.repeat(64), LOG_LEVEL: 'error', APPCRANE_PR_POLL_DISABLED: '1', APPCRANE_GH_MCP_DISABLED: '1' },
    stdio: 'ignore',
  });
  for (let i = 0; i < 160; i++) {
    try { const r = await fetch(`${base}/api/info`); if (r.ok) break; } catch (_) { /* booting */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  const db = new Database(join(dataDir, 'deployhub.db'));
  db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES ('admin','admin@t.test','platform_admin',1,'human')").run();
  const g = db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES ('Nina','nina@client.test','user',1,'guest')").run().lastInsertRowid;
  const a = db.prepare("INSERT INTO apps (name,slug,slot,source_type,auth_mode,visibility) VALUES ('Portal','portal',1,'managed','forward_auth','public')").run().lastInsertRowid;
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'user')").run(a, g);
  db.prepare("INSERT INTO app_access_ends (app_id,user_id,ends_at) VALUES (?,?,datetime('now','+30 days'))").run(a, g);
  db.prepare("INSERT INTO identity_sessions (user_id,token_hash,expires_at,scope) VALUES (?,?,datetime('now','+1 day'),'guest')").run(g, sha(GUEST));
  db.close();
});

after(() => {
  try { child?.kill(); } catch (_) {}
  try { rmSync(dataDir, { recursive: true, force: true }); } catch (_) {}
});

// What a guest is for, and signing out.
const THEIRS = new Set(['GET /api/identity/verify', 'GET /api/identity/handoff', 'GET /guest', 'POST /guest/sign-out', 'POST /api/identity/logout', 'POST /api/identity/logout-beacon']);

test('a guest session is worth nothing on every other route', { timeout: 240_000 }, async () => {
  const { routes } = checkRouteAuthz({ root: REPO });
  const seen = new Set();
  const list = [];
  for (const r of routes) {
    const method = r.key.split(' ')[1];
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) continue;
    const path = r.full.replace(/:(\w+)(\([^)]*\))?[?*+]?/g, (_, p) => (/slug|^app$|repo/i.test(p) ? 'portal' : /^env$/.test(p) ? 'sandbox' : '1')).replace(/[{}]/g, '').replace(/\*\w*/g, 'x');
    const k = `${method} ${path}`;
    if (seen.has(k) || THEIRS.has(k)) continue;
    seen.add(k); list.push({ method, path, k });
  }
  assert.ok(list.length > 600, `only ${list.length} routes were read`);

  let ip = 0;
  const hit = async ({ method, path }, headers) => {
    ip++;
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 15_000);
    try {
      const r = await fetch(base + path, {
        method, redirect: 'manual', signal: ctl.signal,
        headers: { Accept: 'application/json', 'X-Forwarded-For': `10.${(ip >> 16) & 255}.${(ip >> 8) & 255}.${ip & 255}`, ...(method !== 'GET' && { 'Content-Type': 'application/json' }), ...headers },
        ...(method !== 'GET' && { body: '{}' }),
      });
      r.body?.cancel().catch(() => {});
      return r.status;
    } finally { clearTimeout(t); }
  };
  const bad = [];
  const work = [...list];
  let closed = 0;
  await Promise.all(Array.from({ length: 8 }, async () => {
    for (let r = work.shift(); r; r = work.shift()) {
      const nobody = await hit(r, {});
      if (nobody === 401 || nobody === 403) closed++;
      for (const [how, headers] of [['cookie', { Cookie: `cc_token=${GUEST}` }], ['bearer', { Authorization: `Bearer ${GUEST}` }]]) {
        const s = await hit(r, headers);
        // A credential that is no good may turn "sign in" (401) into "refused" (403), never into anything else.
        if (s !== nobody && !([401, 403].includes(s) && [401, 403].includes(nobody))) bad.push(`${r.k} ${how}: ${s}, signed out: ${nobody}`);
      }
    }
  }));
  assert.deepEqual(bad, []);
  assert.ok(closed > 500, `only ${closed} routes refused a visitor who is not signed in`);

  // Not vacuous: the same session does open its app.
  assert.equal(await hit({ method: 'GET', path: '/api/identity/verify?app=portal' }, { Cookie: `cc_token=${GUEST}` }), 200);
});
