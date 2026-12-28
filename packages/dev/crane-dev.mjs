#!/usr/bin/env node
// crane dev: run an AppCrane app on your computer the way AppCrane runs it.
//
//   node crane-dev.mjs                     in the app's folder; the start command comes from deployhub.json
//   node crane-dev.mjs -- npm run dev      or say it here
//
// It starts the app with the variables AppCrane sets, puts a proxy in front that strips
// the app's path and signs who is using it, and answers the service calls (e-mail, chat,
// audit events, tasks) by showing them instead of sending them. You choose who you are
// on the panel, so two browsers can be two people. Background workers run beside the
// app, and scheduled jobs run when you press the button.
//
// Everything listens on 127.0.0.1 only, and nothing leaves this computer. The people,
// the token and the signing secret are made up here and work nowhere else.
// One file, no dependencies, Node 20.12 or newer.

import http from 'node:http';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { parseEnv } from 'node:util';
import { fileURLToPath } from 'node:url';

export const VERSION = '1.0.0';

const HELP = `crane dev: run an AppCrane app on this computer the way AppCrane runs it

  crane dev [folder] [options] [-- start command]

  --port <n>       where you open the app (default 5100)
  --app-port <n>   the PORT the app gets (default 3000, as on AppCrane)
  --env-file <f>   variables for the app (default .env, when there is one)
  --people <f>     a JSON list of people instead of the four made-up ones:
                   [{ "name": "Ana", "email": "ana@example.com", "role": "user", "roles": ["approver"] }]
  --no-workers     do not start the background workers in deployhub.json`;

const ROLES = ['owner', 'admin', 'user', 'viewer'];
const PEOPLE = [
  { name: 'Olga Owner', email: 'olga@example.com', role: 'owner' },
  { name: 'Adam Admin', email: 'adam@example.com', role: 'admin' },
  { name: 'Uma User', email: 'uma@example.com', role: 'user' },
  { name: 'Vic Viewer', email: 'vic@example.com', role: 'viewer' },
];

export function parseArgs(argv) {
  const o = { dir: '.', port: 5100, appPort: 3000, envFile: null, people: null, workers: true, command: null };
  const cut = argv.indexOf('--');
  const args = cut < 0 ? argv : argv.slice(0, cut);
  if (cut >= 0) {
    const c = argv.slice(cut + 1);
    // One word is a whole shell command; several are quoted as they were typed.
    o.command = c.length === 1 ? c[0] : c.map((a) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replaceAll("'", "'\\''")}'`)).join(' ');
    if (!o.command) throw new Error('nothing follows --');
  }
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const value = () => { const v = args[++i]; if (v === undefined) throw new Error(`${a} needs a value`); return v; };
    const port = () => { const n = Number(value()); if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`${a} needs a port number`); return n; };
    if (a === '--port') o.port = port();
    else if (a === '--app-port') o.appPort = port();
    else if (a === '--env-file') o.envFile = value();
    else if (a === '--people') o.people = value();
    else if (a === '--no-workers') o.workers = false;
    else if (a === '--help' || a === '-h') o.help = true;
    else if (a.startsWith('-')) throw new Error(`there is no option ${a}`);
    else o.dir = a;
  }
  if (o.port === o.appPort) throw new Error('--port and --app-port must differ');
  return o;
}

export function loadPeople(list) {
  if (!Array.isArray(list) || !list.length) throw new Error('the people file must be a JSON list with at least one person');
  return list.map((p, i) => {
    if (typeof p?.email !== 'string' || !p.email.includes('@')) throw new Error(`person ${i + 1} needs an email`);
    const role = p.role ?? 'user';
    if (!ROLES.includes(role)) throw new Error(`person ${i + 1}: role is one of ${ROLES.join(', ')}`);
    return { id: i + 1, name: String(p.name || p.email), email: p.email, role, roles: Array.isArray(p.roles) ? p.roles.map(String) : [] };
  });
}

const SIGNED = ['User', 'User-Id', 'User-Email', 'User-Name', 'User-Role', 'App-Role', 'Is-Admin', 'App-Roles'].map((h) => `x-appcrane-${h.toLowerCase()}`);
const SIGNED_V2 = [...SIGNED, 'x-appcrane-auth-via'];
const SIGNED_V3 = [...SIGNED_V2, 'x-appcrane-auth-time', 'x-appcrane-auth-mfa'];

/** The headers AppCrane adds to a request of this person. */
export function identityHeaders(person, secret, { now = Date.now(), since = now } = {}) {
  const h = {
    'x-appcrane-user': person.email, 'x-appcrane-user-id': String(person.id), 'x-appcrane-user-email': person.email,
    'x-appcrane-user-name': encodeURIComponent(person.name), 'x-appcrane-user-role': 'user', 'x-appcrane-app-role': person.role,
    'x-appcrane-is-admin': person.role === 'owner' || person.role === 'admin' ? '1' : '0',
    ...(person.roles.length ? { 'x-appcrane-app-roles': person.roles.join(',') } : {}),
    'x-appcrane-auth-time': String(Math.floor(since / 1000)), 'x-appcrane-auth-mfa': 'totp',
  };
  const ts = String(Math.floor(now / 1000));
  const sig = (v, names) => createHmac('sha256', secret).update([`appcrane-identity-${v}`, ts, ...names.map((n) => `${n}:${h[n] ?? ''}`)].join('\n')).digest('base64url');
  return { ...h, 'x-appcrane-identity-ts': ts, 'x-appcrane-identity-sig': sig('v1', SIGNED), 'x-appcrane-identity-sig-v2': sig('v2', SIGNED_V2), 'x-appcrane-identity-sig-v3': sig('v3', SIGNED_V3) };
}

const slugify = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'app';
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const COOKIE = 'crane_dev_person';

export async function startDev(opts, { say = (l) => console.log(l) } = {}) {
  const dir = resolve(opts.dir);
  if (!existsSync(dir)) throw new Error(`there is no folder ${dir}`);
  const manifestFile = join(dir, 'deployhub.json');
  let manifest = {};
  if (existsSync(manifestFile)) { try { manifest = JSON.parse(readFileSync(manifestFile, 'utf8')); } catch (e) { throw new Error(`deployhub.json is not valid JSON: ${e.message}`); } }
  const command = opts.command || manifest.be?.entry || (existsSync(join(dir, 'package.json')) ? 'npm start' : null);
  if (!command) throw new Error('no start command: add be.entry to deployhub.json, or write it after --, for example: crane dev -- python app.py');
  const slug = slugify(manifest.name || basename(dir));
  if (slug === '_dev' || slug === 'api') throw new Error(`the app cannot be called ${slug}`);
  const people = loadPeople(opts.people ? JSON.parse(readFileSync(resolve(opts.people), 'utf8')) : PEOPLE);
  const envFile = opts.envFile ? resolve(opts.envFile) : join(dir, '.env');
  if (opts.envFile && !existsSync(envFile)) throw new Error(`there is no file ${envFile}`);
  const fileEnv = existsSync(envFile) ? parseEnv(readFileSync(envFile, 'utf8')) : {};

  const secret = randomBytes(32).toString('base64url'); const token = `dev_${randomBytes(24).toString('hex')}`;
  const since = Date.now(); const base = `/${slug}`; const events = []; const tasks = []; const children = new Map();
  const origin = `http://localhost:${opts.port}`;
  const tenants = join(dir, '.crane-dev', 'tenants');
  if (manifest.multitenant) mkdirSync(tenants, { recursive: true });
  const env = {
    ...process.env, ...fileEnv, PORT: String(opts.appPort), CRANE_URL: origin, CRANE_INTERNAL_URL: `http://127.0.0.1:${opts.port}`,
    APPCRANE_SERVICE_TOKEN: token, APPCRANE_IDENTITY_SECRET: secret, APPCRANE_DEV: '1',
    ...(manifest.multitenant ? { APPCRANE_TENANT_ROOT: tenants } : {}),
  };
  let closing = false;
  const note = (kind, title, detail) => { events.unshift({ at: new Date(), kind, title, detail }); events.length = Math.min(events.length, 100); say(`[${kind}] ${title}`); };

  function runChild(key, cmd, extraEnv, { onEnd, prefix } = {}) {
    // Its own process group, so its children end with it.
    const c = spawn(cmd, { cwd: dir, env: { ...env, ...extraEnv }, shell: true, detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'] }); // nosemgrep: spawn-shell-true — the start command of the developer's own project, on their own computer
    let out = '';
    const add = (d) => { out = (out + d).slice(-16_384); for (const l of String(d).replace(/\n$/, '').split('\n')) say(prefix ? `[${prefix}] ${l}` : l); };
    c.stdout.setEncoding('utf8').on('data', add); c.stderr.setEncoding('utf8').on('data', add);
    children.set(key, c);
    let over = false;
    const end = (code) => { if (over) return; over = true; if (children.get(key) === c) children.delete(key); onEnd?.(code, out); };
    c.on('error', (e) => { add(e.message); end(-1); }); c.on('close', end);
    return c;
  }
  const kill = (c, sig) => { try { if (process.platform === 'win32') c.kill(sig); else process.kill(-c.pid, sig); } catch { /* gone */ } };

  const workers = new Map(); // name -> state for the panel
  function startWorker(w, quick = 0) {
    if (closing) return;
    const began = Date.now(); workers.set(w.name, 'running');
    runChild(`worker:${w.name}`, w.command, { APPCRANE_WORKER: w.name }, {
      prefix: w.name,
      onEnd(code) {
        if (closing) return;
        const n = Date.now() - began < 60_000 ? quick + 1 : 1; const wait = Math.min(2 ** n, 60);
        workers.set(w.name, `ended with ${code}, starts again in ${wait} s`); say(`[${w.name}] ended with ${code}, starts again in ${wait} s`);
        setTimeout(() => startWorker(w, n), wait * 1000).unref();
      },
    });
  }
  const jobs = (Array.isArray(manifest.cron) ? manifest.cron : []).filter((j) => j?.name && j?.command);
  const jobRuns = new Map();
  function runJob(j) {
    if (children.has(`job:${j.name}`)) return;
    jobRuns.set(j.name, { text: 'running', out: '' });
    runChild(`job:${j.name}`, j.command, {}, { prefix: j.name, onEnd: (code, out) => { jobRuns.set(j.name, { text: code === 0 ? 'worked' : `failed with ${code}`, out }); note('job', `${j.name} ${code === 0 ? 'worked' : `failed with ${code}`}`); } });
  }

  const send = (res, status, body) => { res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }); res.end(JSON.stringify(body)); };
  const fail = (res, status, code, message) => send(res, status, { error: { code, message } });
  async function readBody(req, max = 5_000_000) {
    const parts = []; let n = 0;
    for await (const d of req) { n += d.length; if (n > max) throw new Error('too large'); parts.push(d); }
    return Buffer.concat(parts);
  }
  const personOf = (req) => {
    const m = new RegExp(`(?:^|;\\s*)${COOKIE}=(\\d+)`).exec(req.headers.cookie || '');
    if (m?.[1] === '0') return null;
    return people.find((p) => p.id === Number(m?.[1])) || people[0];
  };

  // Only this computer, by the names it goes by: a page elsewhere whose own name points
  // here (DNS rebinding) sends its own Host.
  const hosts = new Set(['localhost', '127.0.0.1'].map((h) => `${h}:${opts.port}`));
  const okToken = (v) => { const a = Buffer.from(String(v || '')); const b = Buffer.from(token); return a.length === b.length && timingSafeEqual(a, b); };

  async function service(req, res, path) {
    if (!okToken(req.headers['x-appcrane-service-token'])) return fail(res, 401, 'BAD_SERVICE_TOKEN', 'Invalid or missing X-AppCrane-Service-Token');
    if (path.startsWith('/connections/')) return fail(res, 501, 'NOT_IN_DEV', 'Platform connections are not available in crane dev: their credentials stay on the AppCrane server.');
    let b = {};
    try { const raw = await readBody(req); if (raw.length) b = JSON.parse(raw); } catch { return fail(res, 400, 'BAD_REQUEST', 'The body is not JSON'); }
    const at = `${req.method} ${path}`;
    if (at === 'POST /email') {
      if (!b.to || !b.subject || !(b.text || b.html)) return fail(res, 400, 'VALIDATION', 'to, subject and text or html are required');
      if (![].concat(b.to).every((t) => people.some((p) => p.email.toLowerCase() === String(t).toLowerCase()))) return fail(res, 400, 'VALIDATION', `${b.to} is not a user of this AppCrane. In crane dev the users are: ${people.map((p) => p.email).join(', ')}`);
      note('e-mail', `to ${b.to}: ${b.subject}`, b.text || b.html); return send(res, 202, { queued: true, queue_id: events.length });
    }
    if (at === 'POST /chat') {
      if (!b.destination || !b.text) return fail(res, 400, 'VALIDATION', 'destination and text are required');
      note('chat', `to ${b.destination}${b.title ? `: ${b.title}` : ''}`, b.text); return send(res, 200, { sent: true, destination: b.destination, kind: 'dev' });
    }
    if (at === 'POST /audit/events') {
      if (!/^[a-z0-9_]+(\.[a-z0-9_]+)+$/.test(b.action || '')) return fail(res, 400, 'VALIDATION', 'action must look like "invoice.paid": lower-case words joined by dots');
      const who = b.identity?.['x-appcrane-user-email'] || b.actor?.name || b.actor?.id || 'the app';
      note('audit', `${b.action} by ${who}`, JSON.stringify({ targets: b.targets, metadata: b.metadata }, null, 2)); return send(res, 201, { event: { id: events.length, action: b.action }, deduped: false });
    }
    if (path === '/tasks' && req.method === 'GET') return send(res, 200, { tasks });
    if (at === 'POST /tasks') {
      if (!b.subject) return fail(res, 400, 'VALIDATION', 'subject is required');
      const t = { ...b, id: randomBytes(16).toString('base64url'), status: 'open', created_at: new Date().toISOString() };
      tasks.unshift(t); note('task', b.subject, b.body); return send(res, 201, { task: t });
    }
    const m = /^\/tasks\/([\w-]+)(\/comments)?$/.exec(path); const t = m && tasks.find((x) => x.id === m[1]);
    if (t && m[2] && req.method === 'POST') { note('task', `comment on ${t.subject}`, b.body); return send(res, 201, { comment: { body: b.body } }); }
    if (t && !m[2] && req.method === 'GET') return send(res, 200, { task: t });
    if (t && !m[2] && req.method === 'PATCH') { t.status = b.status; note('task', `${t.subject} is now ${b.status}`); return send(res, 200, { task: t }); }
    return fail(res, 404, 'NOT_FOUND', `crane dev does not answer ${at}`);
  }

  function panel(req) {
    const me = personOf(req);
    const who = [...people, { id: 0, name: 'Nobody signed in', email: '', role: '', roles: [] }].map((p) => `<form method="post" action="/_dev/person"><input type="hidden" name="id" value="${p.id}"><button${(me?.id ?? 0) === p.id ? ' class="on" aria-pressed="true"' : ''}><b>${esc(p.name)}</b><span>${esc([p.role, ...p.roles].filter(Boolean).join(', ') || 'signed out')}</span></button></form>`).join('');
    const js = jobs.map((j) => { const r = jobRuns.get(j.name); return `<li><form method="post" action="/_dev/job"><input type="hidden" name="name" value="${esc(j.name)}"><button${r?.text === 'running' ? ' disabled' : ''}>Run now</button></form> <b>${esc(j.name)}</b> <code>${esc(j.schedule)}</code> ${esc(r?.text || '')}${r?.out ? `<pre>${esc(r.out)}</pre>` : ''}</li>`; }).join('');
    const ws = [...workers].map(([n, s]) => `<li><b>${esc(n)}</b> ${esc(s)}</li>`).join('');
    const ev = events.map((e) => `<li><time>${e.at.toLocaleTimeString()}</time> <b>${esc(e.kind)}</b> ${esc(e.title)}${e.detail ? `<details><summary>Show</summary><pre>${esc(e.detail)}</pre></details>` : ''}</li>`).join('');
    return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>crane dev: ${esc(slug)}</title><style>
:root{color-scheme:light dark}body{font:15px/1.5 system-ui,sans-serif;max-width:760px;margin:32px auto;padding:0 20px}h1{font-size:24px;margin:0}h2{font-size:16px;margin:28px 0 8px}p{margin:4px 0;opacity:.8}ul{list-style:none;padding:0;margin:0}li{padding:8px 0;border-top:1px solid #8884}form{display:inline}
.who{display:flex;flex-wrap:wrap;gap:8px}button{font:inherit;padding:7px 12px;border:1px solid #8888;border-radius:8px;background:transparent;color:inherit;cursor:pointer;text-align:left}.who span{display:block;font-size:13px;opacity:.75}button.on{border-color:#2563eb;box-shadow:inset 0 0 0 1px #2563eb}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#8881;padding:10px;border-radius:8px;font-size:13px;margin:6px 0 0}time{opacity:.6}a.go{display:inline-block;margin-top:12px;padding:8px 14px;border-radius:8px;background:#2563eb;color:#fff;text-decoration:none}</style>
<h1>${esc(manifest.name || slug)}</h1><p>Running on this computer the way AppCrane runs it. Nothing here is sent anywhere.</p><a class="go" href="${base}/">Open the app</a>
<h2>Who are you?</h2><div class="who">${who}</div>
${ws ? `<h2>Background workers</h2><ul>${ws}</ul>` : ''}${js ? `<h2>Scheduled jobs</h2><p>They do not run on their schedule here.</p><ul>${js}</ul>` : ''}
<h2>What the app sent</h2>${ev ? `<ul>${ev}</ul>` : '<p>E-mails, chat messages, audit events and tasks show up here instead of being sent. Reload to see new ones.</p>'}</html>`;
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (!hosts.has(req.headers.host)) return fail(res, 403, 'HOST', `Open this at ${origin}`);
      const url = new URL(req.url, origin); const path = url.pathname;
      if (path.startsWith('/api/service/')) return await service(req, res, path.slice('/api/service'.length));
      const me = personOf(req);
      if (path === '/api/me') return me ? send(res, 200, { user: { id: me.id, name: me.name, email: me.email, username: me.email, role: 'user' }, app: slug, app_role: me.role === 'owner' ? 'admin' : me.role, app_roles: me.roles }) : fail(res, 401, 'UNAUTHORIZED', 'Authentication required');
      if (path === '/api/directory') return me ? send(res, 200, { users: people.map(({ name, email }) => ({ name, email })), count: people.length }) : fail(res, 401, 'UNAUTHORIZED', 'Authentication required');
      if (path === base) { res.writeHead(308, { location: `${base}/${url.search}` }); return res.end(); }
      if (path.startsWith(`${base}/`)) {
        if (!me) { res.writeHead(401, { 'content-type': 'text/html; charset=utf-8' }); return res.end('<!doctype html><meta charset="utf-8"><title>Signed out</title><p style="font:16px system-ui;margin:40px">On AppCrane the sign-in page would open here. <a href="/_dev">Choose who you are</a>.</p>'); }
        return proxy(req, res, me);
      }
      if (req.method === 'POST' && path.startsWith('/_dev/')) {
        // Only from this panel, not from the app's page or another site.
        const from = req.headers.origin;
        if (!from || new URL(from).host !== req.headers.host || (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin')) return fail(res, 403, 'ORIGIN', 'Use the panel');
        const f = new URLSearchParams(String(await readBody(req, 4096)));
        const back = { location: '/_dev' };
        if (path === '/_dev/person') back['set-cookie'] = `${COOKIE}=${Number(f.get('id')) || 0}; Path=/; HttpOnly; SameSite=Lax`;
        else if (path === '/_dev/job') { const j = jobs.find((x) => x.name === f.get('name')); if (j) runJob(j); }
        res.writeHead(303, back); return res.end();
      }
      if (path === '/' || path === '/_dev') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-frame-options': 'DENY' }); return res.end(panel(req)); }
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end(`Nothing at ${path}. The app is at ${base}/: on AppCrane it has a path of its own, so its pages must use relative links or the base path.`);
    } catch (e) { if (!res.headersSent) fail(res, 500, 'DEV', e.message); else res.destroy(); }
  });

  function forwarded(req, me) {
    const h = {};
    for (const [k, v] of Object.entries(req.headers)) if (!k.startsWith('x-appcrane-')) h[k] = v;
    const cookies = String(req.headers.cookie || '').split(/;\s*/).filter((c) => c && !c.startsWith(`${COOKIE}=`)).join('; ');
    if (cookies) h.cookie = cookies; else delete h.cookie;
    return { ...h, ...identityHeaders(me, secret, { since }), 'x-appcrane-auth-mode': 'authenticated', 'x-forwarded-for': '127.0.0.1', 'x-forwarded-proto': 'http', 'x-forwarded-host': req.headers.host };
  }
  const appPath = (url) => url.slice(base.length) || '/';
  // A dev server may listen on ::1 only ("localhost"), so both are tried.
  const target = { host: 'localhost', port: opts.appPort, autoSelectFamily: true };

  function proxy(req, res, me) {
    const up = http.request({ ...target, method: req.method, path: appPath(req.url), headers: forwarded(req, me) }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); r.on('error', () => res.destroy()); });
    up.on('error', () => {
      if (res.headersSent) return res.destroy();
      res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8', 'retry-after': '1' });
      res.end(`The app does not answer on port ${opts.appPort} yet. It must listen on the PORT variable. Reload once it has started.`);
    });
    res.on('close', () => up.destroy());
    req.pipe(up);
  }

  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {});
    const me = personOf(req);
    if (!hosts.has(req.headers.host) || !req.url.startsWith(`${base}/`) || !me) return socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    const up = net.connect(target, () => {
      const h = Object.entries(forwarded(req, me)).flatMap(([k, v]) => [].concat(v).map((x) => `${k}: ${x}`));
      up.write(`${req.method} ${appPath(req.url)} HTTP/1.1\r\n${h.join('\r\n')}\r\n\r\n`); up.write(head);
      up.pipe(socket).pipe(up);
    });
    up.on('error', () => socket.destroy()); socket.on('close', () => up.destroy());
  });

  await new Promise((ok, no) => { server.once('error', (e) => no(e.code === 'EADDRINUSE' ? new Error(`port ${opts.port} is taken; choose another with --port`) : e)); server.listen(opts.port, '127.0.0.1', ok); });

  let ended;
  const done = new Promise((r) => { ended = r; });
  async function close() {
    if (closing) return done;
    closing = true;
    const left = [...children.values()];
    for (const c of left) kill(c, 'SIGTERM');
    const t = setTimeout(() => left.forEach((c) => kill(c, 'SIGKILL')), 5000);
    await Promise.all(left.map((c) => new Promise((r) => { if (c.exitCode !== null || c.signalCode !== null) r(); else c.once('close', r); })));
    clearTimeout(t); server.closeAllConnections(); server.close();
    ended(); return done;
  }
  say(`Starting: ${command}`);
  runChild('app', command, {}, { onEnd(code) { if (!closing) { say(`The app ended with ${code}.`); process.exitCode = code || 0; void close(); } } });
  if (opts.workers) for (const w of Array.isArray(manifest.workers) ? manifest.workers : []) if (w?.name && w?.command && (!w.env || [].concat(w.env).includes('sandbox'))) startWorker(w);
  say(`\nYour app:  ${origin}${base}/\nPanel:     ${origin}/_dev  (who you are, jobs, and what the app sent)\n`);
  return { origin, base, close, done, events, people, token, secret };
}

export async function main(argv = process.argv.slice(2)) {
  try {
    const opts = parseArgs(argv);
    if (opts.help) { console.log(HELP); return; }
    const dev = await startDev(opts);
    for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => void dev.close());
    await dev.done;
  } catch (e) { console.error(`crane dev: ${e.message}`); process.exitCode = 1; }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
