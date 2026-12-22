import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import http from 'http';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// POST /api/apps/:slug/webhook/rotate-secret over a real socket, against a stub
// GitHub: who may rotate (owner, app admin, platform admin; from a dashboard
// session with a recent sign-in), GitHub's hook config replaced before the new
// secret is stored, nothing changed when GitHub refuses, the new secret returned
// once when it must be set by hand, audited without the secret, and the old
// secret no longer verifying a delivery while the new one does.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-hook-rotate-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const gh = { calls: [], hooks: [], patchStatus: 200, listStatus: 200 };
const ghApi = http.createServer((req, res) => {
  let b = '';
  req.on('data', (c) => { b += c; });
  req.on('end', () => {
    gh.calls.push({ method: req.method, url: req.url, auth: req.headers.authorization, body: b ? JSON.parse(b) : null });
    const send = (status, obj) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
    if (req.method === 'GET' && req.url === '/repos/acme/widget/hooks?per_page=100') {
      return gh.listStatus === 200 ? send(200, gh.hooks) : send(gh.listStatus, { message: 'Not Found' });
    }
    const m = req.url.match(/^\/repos\/acme\/widget\/hooks\/(\d+)\/config$/);
    if (req.method === 'PATCH' && m) {
      if (gh.patchStatus !== 200) return send(gh.patchStatus, { message: 'Server Error' });
      return send(200, { url: JSON.parse(b).url, content_type: 'json' });
    }
    send(404, { message: 'Not Found' });
  });
});
await new Promise((r) => ghApi.listen(0, '127.0.0.1', r));
process.env.APPCRANE_GITHUB_API_BASE = `http://127.0.0.1:${ghApi.address().port}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey, encrypt } = await import('../server/services/encryption.js');
const { default: webhooksRouter } = await import('../server/routes/webhooks.js');
const { errorHandler } = await import('../server/utils/errors.js');

const api = express();
api.use(express.json());
api.use('/api/webhooks', webhooksRouter);
api.use('/api/apps', webhooksRouter);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.close(); ghApi.close(); rmSync(ROOT, { recursive: true, force: true }); });

const user = (name, role) => {
  const key = generateApiKey('dhk_t');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key };
};
const session = (userId, ageMinutes) => {
  const tok = crypto.randomBytes(24).toString('base64url');
  db.prepare(`INSERT INTO identity_sessions (user_id, token_hash, expires_at, created_at)
    VALUES (?, ?, datetime('now','+1 day'), datetime('now', ?))`).run(userId, hashApiKey(tok), `-${ageMinutes} minutes`);
  return tok;
};
const PA = user('wpa', 'platform_admin');
const OWNER = user('wowner', 'user');
const ADMIN = user('wadmin', 'user');
const MEMBER = user('wmember', 'user');
const OUTSIDER = user('wout', 'user');
const fresh = (u) => ({ Authorization: `Bearer ${session(u.id, 0)}` });
const key = (u) => ({ 'X-API-Key': u.key });

let slot = 700;
function mkApp(slug, { github = true, pat = true } = {}) {
  const id = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, github_url, branch, github_token_encrypted) VALUES (?, ?, ?, 'github', ?, 'main', ?)")
    .run(slug, slug, slot++, github ? 'https://github.com/acme/widget' : null, pat ? encrypt('ghp_test_pat_value') : null).lastInsertRowid);
  const token = crypto.randomBytes(16).toString('hex');
  const secret = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO webhook_configs (app_id, token, secret) VALUES (?, ?, ?)').run(id, token, secret);
  const role = db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)');
  role.run(id, OWNER.id, 'owner');
  role.run(id, ADMIN.id, 'admin');
  role.run(id, MEMBER.id, 'user');
  return { id, slug, token, secret };
}
const stored = (a) => db.prepare('SELECT secret FROM webhook_configs WHERE app_id = ?').get(a.id).secret;
const audits = (a) => db.prepare("SELECT action, user_id, detail FROM audit_log WHERE app_id = ? AND action LIKE 'webhook-secret-rotate%' ORDER BY id").all(a.id);
const rotate = async (a, headers, body) => {
  const r = await fetch(`${BASE}/api/apps/${a.slug}/webhook/rotate-secret`, { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  return { status: r.status, body: await r.json() };
};
async function deliver(a, secret) {
  const body = JSON.stringify({ zen: 'ping' });
  const sig = 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');
  const r = await fetch(`${BASE}/api/webhooks/${a.token}`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'ping', 'X-Hub-Signature-256': sig }, body });
  return r.status;
}
const hookFor = (a, id = 41) => ({ id, config: { url: `https://crane.example.test/api/webhooks/${a.token}`, content_type: 'json', insecure_ssl: '0', secret: '********' } });

test('authz: unknown app 404, outsider and plain member 403, an API key or a stale session refused, nothing rotated', async () => {
  const a = mkApp('rot-authz');
  gh.hooks = [hookFor(a)];
  gh.calls = [];
  assert.equal((await rotate({ slug: 'no-such-app' }, fresh(PA))).status, 404);
  const out = await rotate(a, fresh(OUTSIDER));
  assert.equal(out.status, 403, JSON.stringify(out.body));
  const mem = await rotate(a, fresh(MEMBER));
  assert.equal(mem.status, 403, JSON.stringify(mem.body));
  assert.match(mem.body.error.message, /app owner and platform admins/);
  assert.equal((await rotate(a, fresh(ADMIN), { manual: true })).status, 403, 'an app admin got the webhook secret');
  const k = await rotate(a, key(OWNER));
  assert.equal(k.status, 403);
  assert.equal(k.body.error.code, 'SESSION_REQUIRED');
  const stale = await rotate(a, { Authorization: `Bearer ${session(OWNER.id, 60)}` });
  assert.equal(stale.status, 401);
  assert.equal(stale.body.error.code, 'STEP_UP_REQUIRED');
  assert.equal(stale.body.error.step_up.action, 'rotate_webhook_secret');
  assert.equal(stored(a), a.secret);
  assert.equal(gh.calls.length, 0, 'GitHub was called for a refused rotation');
  assert.equal(audits(a).length, 0);
});

test('the owner rotates: GitHub hook config PATCHed with the new secret, no secret in the response, audited without it, old secret fails and new verifies', async () => {
  const a = mkApp('rot-ok');
  gh.hooks = [{ id: 7, config: { url: 'https://crane.example.test/api/webhooks/someone-else' } }, hookFor(a, 41)];
  gh.calls = [];
  gh.patchStatus = 200;
  assert.equal(await deliver(a, a.secret), 200, 'the original secret did not verify before rotating');
  const r = await rotate(a, fresh(OWNER));
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.github, 'updated');
  assert.equal(r.body.hook_id, 41);
  assert.equal(r.body.secret, undefined, 'the secret was returned although GitHub already has it');
  const now = stored(a);
  assert.notEqual(now, a.secret);
  assert.match(now, /^[0-9a-f]{64}$/);
  const patch = gh.calls.find((c) => c.method === 'PATCH');
  assert.equal(patch.url, '/repos/acme/widget/hooks/41/config');
  assert.equal(patch.auth, 'token ghp_test_pat_value');
  assert.deepEqual(patch.body, { url: `https://crane.example.test/api/webhooks/${a.token}`, content_type: 'json', insecure_ssl: '0', secret: now });
  const rows = audits(a);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].action, 'webhook-secret-rotate');
  assert.equal(rows[0].user_id, OWNER.id);
  assert.deepEqual(JSON.parse(rows[0].detail), { slug: 'rot-ok', github: 'updated', hook_id: 41, manual: false });
  assert.ok(!rows[0].detail.includes(now) && !rows[0].detail.includes(a.secret));
  assert.equal(await deliver(a, a.secret), 401, 'the old secret still verifies');
  assert.equal(await deliver(a, now), 200, 'the new secret does not verify');
});

test('GitHub refuses the PATCH: 502, secret unchanged, failure audited; manual then rotates and returns the secret once', async () => {
  const a = mkApp('rot-fail');
  gh.hooks = [hookFor(a, 52)];
  gh.patchStatus = 500;
  const r = await rotate(a, fresh(OWNER));
  assert.equal(r.status, 502, JSON.stringify(r.body));
  assert.equal(r.body.error.code, 'GITHUB_HOOK_UPDATE_FAILED');
  assert.equal(r.body.error.manual_available, true);
  assert.equal(stored(a), a.secret);
  assert.equal(await deliver(a, a.secret), 200);
  assert.deepEqual(audits(a).map((x) => x.action), ['webhook-secret-rotate-failed']);
  gh.patchStatus = 200;
  gh.calls = [];
  const m = await rotate(a, fresh(OWNER), { manual: true });
  assert.equal(m.status, 200, JSON.stringify(m.body));
  assert.equal(m.body.github, 'manual');
  assert.equal(m.body.secret, stored(a));
  assert.notEqual(m.body.secret, a.secret);
  assert.equal(gh.calls.length, 0, 'manual still called GitHub');
  assert.ok(!audits(a)[1].detail.includes(m.body.secret));
});

test('no hook registered, listing refused, no PAT, or the GitHub App: the right outcome for each', async () => {
  const none = mkApp('rot-nohook');
  gh.hooks = [];
  const n = await rotate(none, fresh(PA));
  assert.equal(n.status, 200, JSON.stringify(n.body));
  assert.equal(n.body.github, 'manual');
  assert.match(n.body.reason, /no webhook for this app is registered on acme\/widget/);
  assert.equal(n.body.secret, stored(none));

  const listFail = mkApp('rot-listfail');
  gh.listStatus = 404;
  const lf = await rotate(listFail, fresh(OWNER));
  assert.equal(lf.status, 502);
  assert.match(lf.body.error.message, /answered 404 listing/);
  assert.equal(stored(listFail), listFail.secret);
  gh.listStatus = 200;

  const noPat = mkApp('rot-nopat', { pat: false });
  gh.calls = [];
  const np = await rotate(noPat, fresh(OWNER));
  assert.equal(np.body.github, 'manual');
  assert.match(np.body.reason, /no GitHub personal access token/);
  assert.equal(np.body.secret, stored(noPat));

  const inst = mkApp('rot-ghapp');
  db.prepare("INSERT INTO app_github_installations (app_id, slug, installation_id, repo_full_name) VALUES (?, ?, 99, 'acme/widget')").run(inst.id, inst.slug);
  const ia = await rotate(inst, fresh(OWNER));
  assert.equal(ia.body.github, 'manual');
  assert.match(ia.body.reason, /read-only/);
  assert.equal(gh.calls.length, 0, 'GitHub was called for an app it cannot update');
});
