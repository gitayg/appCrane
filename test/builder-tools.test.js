import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'child_process';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import net from 'net';
import { promisify } from 'util';
import express from 'express';
import { signIdentity, signIdentityV2, signIdentityV3, verifyIdentity } from '../packages/tenant/index.js';
import * as sdk from '../packages/sdk/appcrane.js';
import { parseArgs, startDev } from '../packages/dev/crane-dev.mjs';

// The helper files for app code and `crane dev` (v2.212.0). Both languages are held
// to the signer the server uses (packages/tenant), and crane dev to both helpers.
const run = promisify(execFile);
const PY = new URL('../packages/sdk-python', import.meta.url).pathname;
const python = async (code, env = {}) => (await run('python3', ['-B', '-c', `import sys, json; sys.path.insert(0, ${JSON.stringify(PY)})\nfrom appcrane import *\n${code}`], { env: { PATH: process.env.PATH, ...env } })).stdout.trim();
const hasPython = await run('python3', ['--version']).then(() => true, () => false);
const SECRET = 's'.repeat(43);
const NOW = Math.floor(Date.now() / 1000);

function signed(extra = {}, { v3 = true, ts = NOW, secret = SECRET } = {}) {
  const h = { 'x-appcrane-user': 'ana@acme.test', 'x-appcrane-user-id': '42', 'x-appcrane-user-email': 'ana@acme.test', 'x-appcrane-user-name': encodeURIComponent('Ana Ünal'), 'x-appcrane-user-role': 'user', 'x-appcrane-app-role': 'admin', 'x-appcrane-is-admin': '1', 'x-appcrane-app-roles': 'approver,auditor', 'x-appcrane-auth-time': String(NOW - 5), 'x-appcrane-auth-mfa': 'totp', ...extra };
  const get = (n) => h[n.toLowerCase()];
  h['x-appcrane-identity-ts'] = String(ts); h['x-appcrane-identity-sig'] = signIdentity(secret, ts, get); h['x-appcrane-identity-sig-v2'] = signIdentityV2(secret, ts, get);
  if (v3) h['x-appcrane-identity-sig-v3'] = signIdentityV3(secret, ts, get);
  return h;
}
const CASES = [
  ['a person', signed(), 'admin'], ['v2 only', signed({}, { v3: false }), 'admin'], ['view-as', signed({ 'x-appcrane-auth-via': 'view-as:7' }), 'admin'],
  ['nobody', { host: 'x' }, null], ['only an auth mode', { 'x-appcrane-auth-mode': 'bypass' }, null],
  ['no signature', { 'x-appcrane-user-id': '1' }, 401], ['v1 only', (({ 'x-appcrane-identity-sig-v2': _a, 'x-appcrane-identity-sig-v3': _b, ...h }) => h)(signed()), 401],
  ['altered', { ...signed(), 'x-appcrane-app-role': 'owner' }, 401], ['auth-via removed', (({ 'x-appcrane-auth-via': _a, ...h }) => h)(signed({ 'x-appcrane-auth-via': 'app-key' })), 401],
  ['another app', signed({}, { secret: 'other' }), 401], ['old', signed({}, { ts: NOW - 400 }), 401], ['from the future', signed({}, { ts: NOW + 400 }), 401],
];

test('JavaScript: who is behind a request', () => {
  for (const [name, headers, want] of CASES) {
    const get = () => sdk.currentUser({ headers }, { secret: SECRET });
    if (want === 401) assert.throws(get, (e) => e.status === 401, name);
    else assert.equal(get()?.role ?? null, want, name);
  }
  const u = sdk.currentUser(new Request('http://x', { headers: signed() }), { secret: SECRET });
  assert.deepEqual(u, { id: '42', email: 'ana@acme.test', name: 'Ana Ünal', role: 'admin', isAdmin: true, roles: ['approver', 'auditor'], via: 'session', viewedBy: null, authTime: NOW - 5, mfa: 'totp' });
  assert.equal(sdk.currentUser({ headers: CASES[2][1] }, { secret: SECRET }).viewedBy, '7');
  assert.equal(sdk.atLeast(u, 'user'), true); assert.equal(sdk.atLeast(u, 'owner'), false); assert.equal(sdk.atLeast(u, 'boss'), false); assert.equal(sdk.atLeast(null, 'viewer'), false);
  assert.throws(() => sdk.requireUser({ headers: {} }, { secret: SECRET }), (e) => e.status === 401);
  assert.throws(() => sdk.currentUser({ headers: signed() }, { secret: '' }), (e) => e.code === 'NOT_CONFIGURED');
});

test('Python gives the same answers', { skip: !hasPython && 'no python3' }, async () => {
  const out = JSON.parse(await python(`
r = []
for h in json.loads(sys.argv[1] if len(sys.argv) > 1 else ${JSON.stringify(JSON.stringify(CASES.map((c) => c[1])))}):
    try:
        u = current_user(h, secret=${JSON.stringify(SECRET)}); r.append(u.role if u else None)
    except AppCraneError as e: r.append(e.status)
u = current_user(json.loads(${JSON.stringify(JSON.stringify(CASES[2][1]))}), secret=${JSON.stringify(SECRET)})
print(json.dumps([r, [u.id, u.email, u.name, u.is_admin, u.roles, u.via, u.viewed_by, u.auth_time, u.mfa], at_least(u, "user"), at_least(u, "owner"), at_least(None, "viewer")]))`));
  assert.deepEqual(out, [CASES.map((c) => c[2]), ['42', 'ana@acme.test', 'Ana Ünal', true, ['approver', 'auditor'], 'view-as', '7', NOW - 5, 'totp'], true, false, false]);
});

test('the server hands the files out without sign-in, and only those', async () => {
  const { default: sdkRoutes } = await import('../server/routes/sdk.js'); const { errorHandler } = await import('../server/utils/errors.js');
  const app = express(); app.use('/api/sdk', sdkRoutes); app.use(errorHandler);
  const s = await new Promise((r) => { const x = app.listen(0, '127.0.0.1', () => r(x)); });
  try {
    for (const f of ['appcrane.js', 'appcrane.py', 'crane-dev.mjs']) { const r = await fetch(`http://127.0.0.1:${s.address().port}/api/sdk/${f}`); assert.equal(r.status, 200); assert.match(await r.text(), /AppCrane/); }
    assert.equal((await fetch(`http://127.0.0.1:${s.address().port}/api/sdk/..%2f..%2fpackage.json`)).status, 404);
  } finally { s.close(); }
});

const freePort = () => new Promise((r) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => r(port)); }); });
const until = async (fn) => { for (let i = 0; i < 150; i++) { try { const v = await fn(); if (v) return v; } catch { /* not yet */ } await new Promise((r) => setTimeout(r, 50)); } return null; };
let dev = null;
after(async () => { await dev?.close(); });

test('crane dev: arguments', () => {
  assert.equal(parseArgs(['--', 'npm', 'run', 'dev']).command, 'npm run dev');
  assert.equal(parseArgs(['--', 'npm run dev && x']).command, 'npm run dev && x');
  assert.equal(parseArgs(['--', 'node', '-e', "it's"]).command, "node -e 'it'\\''s'");
  assert.deepEqual([parseArgs(['app', '--port', '9']).dir, parseArgs(['app', '--port', '9']).port], ['app', 9]);
  for (const bad of [['--port'], ['--port', 'x'], ['--nope'], ['--port', '3000'], ['--']]) assert.throws(() => parseArgs(bad), undefined, bad.join(' '));
});

test('crane dev: an app sees what it would see on AppCrane', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'crane-dev-'));
  const [port, appPort] = [await freePort(), await freePort()];
  writeFileSync(join(dir, 'deployhub.json'), JSON.stringify({ name: 'My App', be: { entry: 'node app.mjs' }, workers: [{ name: 'queue', command: 'echo "worker $APPCRANE_WORKER"; sleep 60' }], cron: [{ name: 'nightly', schedule: '0 2 * * *', command: 'echo "job ran with $FROM_FILE"' }] }));
  writeFileSync(join(dir, '.env'), 'FROM_FILE=yes\n');
  writeFileSync(join(dir, 'app.mjs'), `import http from 'node:http';
import * as c from ${JSON.stringify(new URL('../packages/sdk/appcrane.js', import.meta.url).href)};
http.createServer(async (req, res) => {
  try {
    const user = c.requireUser(req); const out = { path: req.url, user, cookie: req.headers.cookie || null, mode: req.headers['x-appcrane-auth-mode'], headers: req.headers };
    if (req.url === '/send') { out.mail = await c.sendEmail({ to: user.email, subject: 'Hi <b>', text: 'Body' }); out.chat = await c.sendChat('team', 'hello'); out.audit = await c.audit(req, 'thing.done', { metadata: { n: 1 } }); out.task = await c.tasks.create({ subject: 'Do it' }); out.list = (await c.tasks.list()).length; out.bad = await c.sendEmail({ to: 'x@else.test', subject: 'a', text: 'b' }).catch((e) => [e.status, e.code]); out.conn = (await c.connection('github', '/x')).status; }
    res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(out));
  } catch (e) { res.statusCode = e.status || 500; res.end(e.message); }
}).on('upgrade', (req, s) => { s.on('error', () => {}); s.write('HTTP/1.1 101 Switching Protocols\\r\\nConnection: Upgrade\\r\\nUpgrade: x\\r\\n\\r\\n' + req.url + ' ' + c.currentUser(req).email); s.on('data', (d) => s.end(d)); }).listen(process.env.PORT);
`);
  const lines = [];
  dev = await startDev({ ...parseArgs([dir, '--port', String(port)]), appPort }, { say: (l) => lines.push(l) });
  const get = (path, headers = {}, init = {}) => fetch(dev.origin + path, { redirect: 'manual', headers, ...init });
  assert.equal(dev.base, '/my-app');
  assert.ok(await until(async () => (await get('/my-app/')).status === 200), lines.join('\n'));
  assert.equal((await get('/my-app')).headers.get('location'), '/my-app/');

  const first = await (await get('/my-app/a?b=1', { cookie: 'mine=1; crane_dev_person=3', 'X-AppCrane-User-Id': '1', 'X-AppCrane-Evil': 'x' })).json();
  assert.deepEqual([first.path, first.user.email, first.user.role, first.user.id, first.cookie, first.mode], ['/a?b=1', 'uma@example.com', 'user', '3', 'mine=1', 'authenticated']);
  assert.equal(first.headers['x-appcrane-evil'], undefined);
  assert.equal(verifyIdentity({ headers: first.headers }, { secret: dev.secret, requireV3: true }).userId, '3', 'appcrane-tenant accepts it too');
  assert.equal((await get('/my-app/', { cookie: 'crane_dev_person=0' })).status, 401);
  const me = await (await get('/api/me')).json(); assert.equal(me.user.email, 'olga@example.com'); assert.equal(me.app_role, 'admin');

  const sent = await (await get('/my-app/send')).json();
  assert.equal(sent.mail.queued, true); assert.equal(sent.chat.sent, true); assert.equal(sent.audit.event.action, 'thing.done'); assert.equal(sent.task.status, 'open'); assert.equal(sent.list, 1);
  assert.deepEqual(sent.bad, [400, 'VALIDATION']); assert.equal(sent.conn, 501);
  assert.equal((await get('/api/service/tasks')).status, 401, 'the service needs the token');
  const panel = await (await get('/_dev')).text();
  assert.match(panel, /Hi &#60;b&#62;/); assert.match(panel, /thing\.done by olga@example\.com/); assert.match(panel, /nightly/); assert.match(panel, /queue<\/b> running/);
  assert.ok(await until(() => lines.includes('[queue] worker queue')));

  const post = (path, body, origin) => get(path, { 'content-type': 'application/x-www-form-urlencoded', ...(origin ? { origin } : {}) }, { method: 'POST', body });
  assert.equal((await post('/_dev/job', 'name=nightly')).status, 403); assert.equal((await post('/_dev/job', 'name=nightly', 'https://evil.test')).status, 403);
  assert.equal((await post('/_dev/job', 'name=nightly', dev.origin)).status, 303);
  assert.ok(await until(() => lines.includes('[nightly] job ran with yes')));
  assert.match((await post('/_dev/person', 'id=2', dev.origin)).headers.get('set-cookie'), /crane_dev_person=2; Path=\/; HttpOnly/);

  // Another name for this address is refused, and WebSockets pass.
  const raw = (text) => new Promise((r) => { let out = ''; const s = net.connect(port, '127.0.0.1', () => s.write(text)); s.on('data', (d) => { out += d; if (out.includes('/ws ')) { s.write('bye'); } if (/bye|\}$/.test(out)) s.end(); }); s.on('close', () => r(out)); });
  assert.match(await raw('GET /_dev HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n'), /403/);
  assert.match(await raw(`GET /my-app/ws HTTP/1.1\r\nHost: localhost:${port}\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n`), /101[\s\S]*\/ws olga@example\.combye/);

  if (hasPython) {
    const env = { CRANE_INTERNAL_URL: `http://127.0.0.1:${port}`, APPCRANE_SERVICE_TOKEN: dev.token, http_proxy: 'http://127.0.0.1:9' };
    const out = JSON.parse(await python(`
r = [send_email("uma@example.com", "From Python", text="x")["queued"], send_chat("team", "x")["sent"], audit(None, "py.done")["event"]["action"]]
t = create_task("Py"); r += [set_task_status(t["id"], "done")["status"], len(list_tasks())]
try: send_email("no@else.test", "a", text="b")
except AppCraneError as e: r += [e.status, e.code]
print(json.dumps(r))`, env));
    assert.deepEqual(out, [true, true, 'py.done', 'done', 2, 400, 'VALIDATION']);
  }
  await dev.close();
  assert.equal(await fetch(dev.origin).then(() => 'open', () => 'closed'), 'closed');
  assert.equal(await until(() => new Promise((r) => { const s = net.connect(appPort, '127.0.0.1'); s.on('connect', () => { s.destroy(); r(false); }); s.on('error', () => r(true)); })), true, 'the app ended too');
});

test('crane dev from the command line: ends with the app and its exit code', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'crane-dev-'));
  const args = [new URL('../cli/index.js', import.meta.url).pathname, 'dev', dir, '--port', String(await freePort()), '--app-port', String(await freePort())];
  const go = (extra) => new Promise((r) => { let out = ''; const c = spawn(process.execPath, [...args, ...extra], { stdio: ['ignore', 'pipe', 'pipe'] }); c.stdout.on('data', (d) => { out += d; }); c.stderr.on('data', (d) => { out += d; }); c.on('close', (code) => r({ code, out })); });
  const none = await go([]); assert.equal(none.code, 1); assert.match(none.out, /no start command/);
  const r = await go(['--', 'echo "id $APPCRANE_DEV"; exit 7']);
  assert.equal(r.code, 7); assert.match(r.out, /id 1/); assert.match(r.out, /Panel:/);
});
