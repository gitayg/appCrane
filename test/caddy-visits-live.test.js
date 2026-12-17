import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, chmodSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync } from 'child_process';
import http from 'http';
import express from 'express';

// Visits counted from Caddy's visits log (services/caddyVisits.js,
// visitLogTail.js), through a real caddy:2 running the Caddyfile AppCrane
// generates, real containers and the real identity and wake handlers:
//   - each route kind without forward_auth counts for its own app env: a
//     headless /<slug> route, an auth-bypass path, a custom domain without
//     custom_domain_auth, and, isolated, a headless app host, a bypass path on
//     an app host and the platform host's machine route (POST);
//   - a forward_auth route is counted at verify (with the user), never in the
//     log; the dashboard and a refused anonymous request are not counted;
//   - a line holds no request detail, the redacted access log keeps the bypass
//     and headless requests, and Caddy writes no access line to stderr;
//   - a sleeping env on each of those routes is woken by a request there; the
//     request answered by the wake rewrite is not a visit, the one the 307
//     brings back is;
//   - a custom domain without sign-in whose app is down (not asleep) shows
//     the page with no dashboard link;
//   - a request still open through Caddy (its line not written yet) keeps
//     its env running (admin API /reverse_proxy/upstreams), and without an
//     answer from that API a Caddy-counted env is not stopped.
// Faked: only the sleeper's clock.

let noDocker = false;
try { execFileSync('docker', ['info'], { stdio: 'ignore', timeout: 15000 }); } catch { noDocker = true; }
try { if (!noDocker) execFileSync('docker', ['image', 'inspect', 'caddy:2'], { stdio: 'ignore' }); } catch { noDocker = true; }
try { if (!noDocker) execFileSync('docker', ['image', 'inspect', 'python:3.12-alpine'], { stdio: 'ignore' }); } catch { noDocker = true; }

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-visits-live-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';
// Paths inside the Caddy container; the host directory is mounted there.
process.env.CADDY_VISITS_LOG_FILE = '/visits/appcrane-visits.log';
process.env.CADDY_ACCESS_LOG_FILE = '/visits/access.log';

const DAY = 24 * 60 * 60_000;
const P = process.pid % 100000;
const CRANE = 'crane.test.local';
const ISO = 'apps.test.local';
const DOMAIN = `cvopen${P}.example.test`;
const SECRET = `QSECRET${P}x`;
const SLOT0 = 700 + (process.pid % 40) * 4;
const containers = [];
const cleanup = [];
after(() => {
  for (const c of containers) { try { execFileSync('docker', ['rm', '-f', c], { stdio: 'ignore', timeout: 30000 }); } catch { /* gone */ } }
  for (const f of cleanup) { try { f(); } catch { /* best effort */ } }
});

const APP_PY = `
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def answer(self):
        n = int(self.headers.get("content-length") or 0)
        if n: self.rfile.read(n)
        body = json.dumps({"from": "app", "method": self.command, "path": self.path}).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers(); self.wfile.write(body)
    do_GET = answer
    do_POST = answer
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 3000), H).serve_forever()
`;

function request(port, host, path, { method = 'GET', headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method, headers: { Host: host, ...headers } }, res => {
      let body = '';
      res.on('data', c => body += c);
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    if (method === 'POST') req.write('{}');
    req.end();
  });
}
const state = (name) => execFileSync('docker', ['inspect', '-f', '{{.State.Status}}', name], { encoding: 'utf8' }).trim();

function forCaddy(cf, cranePort, adminPort) {
  // The admin API published to the host, so the sleeper can ask Caddy for the
  // requests it is proxying (caddyUpstreams.js), as it asks localhost:2019 on a server.
  return cf
    .replace(/^import .*$/m, '')
    .replace(/\n {4}on_demand_tls \{\n[^}]*\}\n/, '\n')
    .replace(/^ {4}tls \{\n {8}on_demand\n {4}\}\n/gm, '')
    .replace(/^(\S.*) \{$/gm, (_m, addr) => `http://${addr} {`)
    .replace(/127\.0\.0\.1:5001/g, `host.docker.internal:${cranePort}`)
    .replace(/127\.0\.0\.1:(\d+)/g, 'host.docker.internal:$1')
    .replace(/^(# Managed[^\n]*\n\n)(\{\n)?/, (_m, head, open) =>
      `${head}{\n    admin 0.0.0.0:2019 {\n        origins 127.0.0.1:${adminPort}\n    }\n` + (open ? '' : '}\n'));
}

test('every route without forward_auth counts for its env, AppCrane\'s own traffic does not, and each wakes a sleeping env', { skip: noDocker && 'docker, caddy:2 or python:3.12-alpine unavailable', timeout: 420_000 }, async (t) => {
  const { initDb, getDb } = await import('../server/db.js');
  const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
  initDb();
  const db = getDb();
  const sleeper = await import('../server/services/envSleeper.js');
  const { flushActivity, activityOf } = await import('../server/services/envActivity.js');
  const tail = await import('../server/services/visitLogTail.js');
  const { sleepRow } = await import('../server/services/envSleepState.js');
  const { getPortsForSlot } = await import('../server/services/portAllocator.js');
  const { generateCaddyfile, setAccessLogDirCheck } = await import('../server/services/caddy.js');
  setAccessLogDirCheck(() => true);

  const key = generateApiKey('dhk_user');
  const userId = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('cvowner','cvowner@t.test','user',?,1,'human')").run(hashApiKey(key)).lastInsertRowid);
  const mk = (slug, slot, cols = {}) => {
    const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,auth_mode) VALUES (?,?,?,'managed','authenticated')").run(slug, slug, slot).lastInsertRowid);
    for (const [k, v] of Object.entries(cols)) db.prepare(`UPDATE apps SET ${k} = ? WHERE id = ?`).run(v, id);
    db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, userId);
    db.prepare("INSERT INTO deployments (app_id, env, status, started_at, finished_at) VALUES (?, 'production', 'live', datetime('now','-30 days'), datetime('now','-30 days'))").run(id);
    return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
  };
  const hl = mk(`cvhl${P}`, SLOT0, { auth_mode: 'headless' });
  const bp = mk(`cvbp${P}`, SLOT0 + 1, { auth_bypass_paths: JSON.stringify(['/hook']) });
  const cd = mk(`cvcd${P}`, SLOT0 + 2, { domain: DOMAIN, custom_domain_auth: 0 });
  const au = mk(`cvau${P}`, SLOT0 + 3);
  const apps = [hl, bp, cd, au];
  const cname = (a) => `appcrane-${a.slug}-production`;
  for (const a of apps) {
    containers.push(cname(a));
    execFileSync('docker', ['run', '-d', '--name', cname(a), '--label', 'appcrane=true', '--restart=on-failure:2',
      '-p', `127.0.0.1:${getPortsForSlot(a.slot).prod_be}:3000`, 'python:3.12-alpine', 'python', '-c', APP_PY], { stdio: 'pipe', timeout: 120000 });
  }

  const identityRoutes = (await import('../server/routes/identity.js')).default;
  const { handleSleepingRequest, handleUnsignedDomainCrash, _setWaitsForTests } = await import('../server/services/sleepWakeHandler.js');
  _setWaitsForTests({ api: 90_000, browser: 5_000 });
  cleanup.push(() => _setWaitsForTests({ api: 25_000, browser: 5_000 }));
  const craneHits = [];
  const crane = express();
  crane.use((req, _res, next) => { craneHits.push(req.originalUrl); next(); });
  crane.use('/api/identity', identityRoutes);
  crane.all('/api/_crashed/*splat', async (req, res) => {
    if (await handleSleepingRequest(req, res)) return;
    const slug = req.originalUrl.slice('/api/_crashed/'.length).split(/[/?#]/)[0].replace(/-sandbox$/, '');
    if (handleUnsignedDomainCrash(db, req, res, slug)) return;
    res.status(503).type('text').send('crash page with a dashboard link');
  });
  crane.use((_req, res) => res.status(200).type('text').send('dashboard'));
  const craneSrv = await new Promise(r => { const s = crane.listen(0, '127.0.0.1', () => r(s)); });
  cleanup.push(() => { craneSrv.closeAllConnections?.(); craneSrv.close(); });
  const cranePort = craneSrv.address().port;

  const scratch = mkdtempSync(join(tmpdir(), 'crane-visits-caddy-'));
  chmodSync(scratch, 0o777);
  const hostVisits = join(scratch, 'appcrane-visits.log');
  const caddyName = `appcrane-visits-caddy-${process.pid}`;
  containers.push(caddyName);
  const caddyPort = 22000 + (process.pid % 20000);
  const adminPort = caddyPort + 1;
  const { inFlightByPort } = await import('../server/services/caddyUpstreams.js');
  const inFlight = () => inFlightByPort({ adminUrl: `http://127.0.0.1:${adminPort}` });
  function runCaddy() {
    try { execFileSync('docker', ['rm', '-f', caddyName], { stdio: 'ignore' }); } catch { /* none */ }
    writeFileSync(join(scratch, 'Caddyfile'), forCaddy(generateCaddyfile(), cranePort, adminPort));
    execFileSync('docker', ['run', '-d', '--name', caddyName, '--add-host', 'host.docker.internal:host-gateway',
      '-p', `127.0.0.1:${caddyPort}:80`, '-p', `127.0.0.1:${adminPort}:2019`, '-v', `${join(scratch, 'Caddyfile')}:/etc/caddy/Caddyfile:ro`, '-v', `${scratch}:/visits`, 'caddy:2'], { stdio: 'pipe', timeout: 90000 });
  }
  const get = (host, path, o) => request(caddyPort, host, path, o);
  async function until200(host, path, headers = {}) {
    for (let i = 0; i < 80; i++) {
      try { const r = await get(host, path, { headers }); if (r.status === 200) return r; } catch { /* starting */ }
      await new Promise(r => setTimeout(r, 250));
    }
    return null;
  }
  const visitLines = () => (existsSync(hostVisits) ? readFileSync(hostVisits, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)) : []);
  const tagged = (a) => visitLines().filter(l => l.appcrane_env === `${a.id}:production`);
  const settle = () => new Promise(r => setTimeout(r, 400));
  const counted = (a) => { tail.pollVisitLog({ db }); flushActivity(db); return activityOf(db, a.id, 'production'); };

  // ── Platform host, isolation off ────────────────────────────────────────
  runCaddy();
  if (!await until200(CRANE, `/${hl.slug}/warm`)) { t.skip('caddy container cannot reach the host upstreams (host-gateway networking unavailable)'); return; }
  for (const a of [bp, au]) assert.ok(await until200(CRANE, `/${a.slug}/warm`, { 'X-API-Key': key }), `${a.slug} not serving`);
  assert.ok(await until200(DOMAIN, '/warm'));
  await settle();
  tail._resetVisitLogForTests({ path: hostVisits });
  assert.ok(tail.pollVisitLog({ db }) >= 0, 'the visits log Caddy writes cannot be read');
  assert.equal(tail.visitsMeasured(), true);
  const startLines = visitLines().length;
  flushActivity(db);
  db.prepare('UPDATE env_activity_last SET last_request_at = NULL, last_user_id = NULL').run();
  for (const a of apps) assert.equal(activityOf(db, a.id, 'production').lastRequestAt, null);

  const before = Date.now() - 1000;
  assert.equal((await get(CRANE, `/${hl.slug}/a?tok=${SECRET}`)).status, 200);
  assert.equal((await get(CRANE, `/${bp.slug}/hook/b?tok=${SECRET}`)).status, 200);
  assert.equal((await get(DOMAIN, `/c?tok=${SECRET}`)).status, 200);
  assert.notEqual((await get(CRANE, `/${bp.slug}/private`, { headers: { Accept: 'application/json' } })).status, 200, 'an anonymous request reached a forward_auth route');
  assert.equal((await get(CRANE, `/${au.slug}/d`, { headers: { 'X-API-Key': key } })).status, 200);
  assert.equal((await get(CRANE, `/dashboard?tok=${SECRET}`)).body, 'dashboard');
  await settle();

  const lines = visitLines().slice(startLines);
  const kinds = Object.fromEntries([hl, bp, cd, au].map(a => [a.slug, lines.filter(l => l.appcrane_env === `${a.id}:production`).length]));
  assert.deepEqual(kinds, { [hl.slug]: 1, [bp.slug]: 1, [cd.slug]: 1, [au.slug]: 0 }, `tagged lines per app: ${JSON.stringify(lines)}`);
  assert.equal(lines.length, 3, `untagged requests reached the visits log: ${JSON.stringify(lines)}`);
  const raw = readFileSync(hostVisits, 'utf8');
  assert.doesNotMatch(raw, new RegExp(SECRET), 'a query string reached the visits log');
  assert.doesNotMatch(raw, /remote_ip|"uri"|User-Agent|X-Api-Key/i, 'request detail reached the visits log');
  for (const a of [hl, bp, cd]) {
    const act = counted(a);
    assert.ok(act.lastRequestAt >= Math.floor(before / 1000) * 1000, `${a.slug}: its request was not counted`);
    assert.equal(act.lastUserId, null, `${a.slug}: a user on a route nobody signed in to`);
  }
  assert.equal(activityOf(db, au.id, 'production').lastUserId, userId, 'the forward_auth route lost its signed-in visitor');
  const access = readFileSync(join(scratch, 'access.log'), 'utf8');
  assert.match(access, new RegExp(`/${bp.slug}/hook/b\\?redacted`), 'the bypass request left the redacted access log');
  assert.match(access, new RegExp(`/${hl.slug}/a\\?redacted`), 'the headless request left the redacted access log');
  assert.doesNotMatch(access, new RegExp(SECRET));
  const stderr = execFileSync('sh', ['-c', `docker logs ${caddyName} 2>&1`], { encoding: 'utf8' });
  assert.match(stderr, /serving initial configuration|server running/, 'read nothing from Caddy\'s output');
  assert.doesNotMatch(stderr, /handled request/, 'an access line went to Caddy\'s default logger (the journal)');
  assert.doesNotMatch(stderr, new RegExp(SECRET));

  // ── A request still open holds its env awake ────────────────────────────
  // The visits log gets a line when a request ends; one still streaming is
  // seen only through Caddy's admin API.
  const held = http.request({ host: '127.0.0.1', port: caddyPort, path: `/${hl.slug}/stream`, method: 'POST',
    headers: { Host: CRANE, 'content-length': '1000000' } });
  held.on('error', () => {});
  held.write('x');
  await settle();
  const busy = await sleeper.runSleeper({ now: () => Date.now() + 8 * DAY, processStart: 0, inFlight });
  assert.ok(busy.skipped.some(s => s.name === cname(hl) && /request\(s\) open through Caddy/.test(s.why)), `an env with an open request was stopped: ${JSON.stringify(busy)}`);
  assert.equal(state(cname(hl)), 'running');
  held.destroy();
  await settle();
  // Without an answer from the admin API, only envs counted from the log wait.
  for (const a of [bp, cd]) assert.ok(busy.slept.some(s => s.name === cname(a)), `${a.slug} was held by another env's open request: ${JSON.stringify(busy)}`);
  const unknown = await sleeper.runSleeper({ now: () => Date.now() + 8 * DAY, processStart: 0, inFlight: async () => null });
  assert.ok(unknown.skipped.some(s => s.name === cname(hl) && /open requests unknown/.test(s.why)), JSON.stringify(unknown));

  // ── Sleep the three, then wake each from its own route ─────────────────
  const r = await sleeper.runSleeper({ now: () => Date.now() + 8 * DAY, processStart: 0, inFlight });
  for (const a of [hl, bp, cd]) {
    assert.ok([...busy.slept, ...r.slept].some(s => s.name === cname(a) && s.reason === 'inactive'), `${a.slug} not stopped: ${JSON.stringify(r)}`);
    assert.equal(state(cname(a)), 'exited');
  }
  for (const [a, host, path] of [[cd, DOMAIN, '/page/1?q=2'], [hl, CRANE, `/${hl.slug}/z?q=3`], [bp, CRANE, `/${bp.slug}/hook/y?q=4`]]) {
    const was = counted(a).lastRequestAt;
    const woke = await get(host, path);
    assert.equal(woke.status, 307, `${a.slug}: ${woke.status} ${woke.body.slice(0, 200)}`);
    assert.equal(woke.headers.location, a === cd ? '/page/1?q=2' : path, `${a.slug}: the 307 went elsewhere`);
    assert.equal(state(cname(a)), 'running');
    assert.equal(sleepRow(db, a.id, 'production').state, 'awake');
    await settle();
    const wakeLine = tagged(a).at(-1);
    assert.equal(wakeLine.appcrane_skip, '1', `${a.slug}: the request answered by the wake rewrite is not marked: ${JSON.stringify(wakeLine)}`);
    assert.equal(counted(a).lastRequestAt, was, `${a.slug}: the wake rewrite counted as a visit`);
    const landed = await get(host, woke.headers.location);
    assert.equal(landed.status, 200);
    await settle();
    assert.ok(counted(a).lastRequestAt > was, `${a.slug}: the request the 307 brought back was not counted`);
  }
  assert.ok(craneHits.some(u => u.startsWith(`/api/_crashed/${cd.slug}/page/1`)), 'the custom domain did not go through the wake rewrite');
  // The failed upstream requests above logged error lines; they go through the
  // redacting error logger, not the default one.
  const afterWake = execFileSync('sh', ['-c', `docker logs ${caddyName} 2>&1`], { encoding: 'utf8' });
  assert.doesNotMatch(afterWake, /http\.log\.(error|access)/, 'a request line went to Caddy\'s default logger (the journal)');

  // A custom domain without sign-in whose app is down, not asleep: Caddy's page
  // text, no dashboard link, and still not a visit.
  execFileSync('docker', ['stop', cname(cd)], { stdio: 'ignore', timeout: 60000 });
  const down = await get(DOMAIN, '/x', { headers: { Accept: 'text/html' } });
  assert.equal(down.status, 503);
  assert.match(down.body, new RegExp(`${cd.slug} is unavailable`));
  assert.doesNotMatch(down.body, /dashboard/i, 'the app\'s public was pointed at the platform');
  execFileSync('docker', ['start', cname(cd)], { stdio: 'ignore', timeout: 60000 });

  // ── Isolation on: app hosts and the platform host's machine route ──────
  db.prepare("INSERT INTO settings (key, value) VALUES ('app_isolation_domain', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(ISO);
  runCaddy();
  assert.ok(await until200(`${hl.slug}.${ISO}`, '/warm'), 'isolated caddy did not come up');
  await settle();
  tail._resetVisitLogForTests({ path: hostVisits });
  tail.pollVisitLog({ db });
  flushActivity(db);
  const isoStart = visitLines().length;
  assert.equal((await get(`${hl.slug}.${ISO}`, `/e?tok=${SECRET}`)).status, 200);
  assert.equal((await get(`${bp.slug}.${ISO}`, `/hook/f?tok=${SECRET}`)).status, 200);
  const legacy = await get(CRANE, `/${hl.slug}/g`, { method: 'POST', headers: { 'content-type': 'application/json' } });
  assert.equal(legacy.status, 200, 'the machine route did not proxy a POST');
  assert.equal((await get(CRANE, `/${hl.slug}/h`)).status, 308);
  assert.equal((await get(`${au.slug}.${ISO}`, '/i', { headers: { Accept: 'application/json' } })).status === 200, false);
  // AppCrane's own route on a headless app host: on a site whose only other
  // logger is the visits logger, so it must reach the discard logger.
  await get(`${hl.slug}.${ISO}`, `/api/me?tok=${SECRET}`);
  await settle();
  const isoErr = execFileSync('sh', ['-c', `docker logs ${caddyName} 2>&1`], { encoding: 'utf8' });
  assert.doesNotMatch(isoErr, /handled request|http\.log\./, 'a request line went to Caddy\'s default logger (the journal)');
  assert.doesNotMatch(isoErr, new RegExp(SECRET));
  const isoLines = visitLines().slice(isoStart);
  assert.deepEqual(isoLines.map(l => l.appcrane_env).sort(), [`${bp.id}:production`, `${hl.id}:production`, `${hl.id}:production`].sort(),
    `isolated: ${JSON.stringify(isoLines)}`);
  assert.ok(isoLines.every(l => l.status === 200), 'a redirect or a refused request was counted');
});
