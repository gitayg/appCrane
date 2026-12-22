// What AppCrane reads from a caller or an app before it can trust it is
// bounded: JSON bodies (middleware/jsonBody.js), a pushed repository's
// directories (services/pushedTreeScan.js) and a hosted app's answer to a
// probe (services/appProbeFetch.js).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { execFileSync } from 'node:child_process';

const ROOT = mkdtempSync(join(tmpdir(), 'crane-limits-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const { hashApiKey } = await import('../server/services/encryption.js');
const { createJsonBody, hasLiveCredential } = await import('../server/middleware/jsonBody.js');
const { fetchAppProbe } = await import('../server/services/appProbeFetch.js');
const { secretEnvFilesInPush, hasTooManyFiles, secretEntriesIn } = await import('../server/services/pushedTreeScan.js');
const express = (await import('express')).default;
const db = getDb();

const servers = [];
after(() => { for (const s of servers) { s.closeAllConnections(); s.close(); } db.close(); rmSync(ROOT, { recursive: true, force: true }); });
const listen = (handler) => new Promise((resolve) => {
  const s = createServer(handler).listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${s.address().port}`));
  servers.push(s);
});

const uid = db.prepare("INSERT INTO users (name, email, role, api_key_hash, active) VALUES ('a','a@x.invalid','user',?,1)").run(hashApiKey('dhk_user_live')).lastInsertRowid;
db.prepare("INSERT INTO users (name, email, role, api_key_hash, active) VALUES ('b','b@x.invalid','user',?,0)").run(hashApiKey('dhk_user_off'));
db.prepare("INSERT INTO users (name, email, role, api_key_hash, active, api_key_expires_at) VALUES ('c','c@x.invalid','user',?,1,'2001-01-01 00:00:00')").run(hashApiKey('dhk_user_old'));
db.prepare("UPDATE users SET api_key_expires_at = '2001-01-01 00:00:00' WHERE name = 'c'").run();
db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, '2999-01-01 00:00:00'), (?, ?, '2001-01-01 00:00:00')").run(uid, hashApiKey('sess-live'), uid, hashApiKey('sess-old'));
db.prepare("INSERT INTO user_mcp_keys (user_id, key_hash, label) VALUES (?, ?, 'k')").run(uid, hashApiKey('dhk_mcp_live'));
db.prepare("INSERT INTO settings (key, value) VALUES ('scim_token_hash', ?)").run(hashApiKey('scim-live'));

const app = express();
app.use(createJsonBody());
app.post('/', (req, res) => res.json({ n: req.body.s?.length ?? null }));
app.use((err, _req, res, _next) => res.status(err.status || 500).json({ type: err.type }));
const base = await listen(app);
const post = (body, headers = {}) => fetch(base, { method: 'POST', body, headers: { 'content-type': 'application/json', ...headers } });

test('a compressed JSON body is refused before it is inflated, with or without a credential', async () => {
  const gz = gzipSync(JSON.stringify({ s: 'a'.repeat(5_000_000) }));
  assert.ok(gz.length < 10_000);
  for (const h of [{}, { 'x-api-key': 'dhk_user_live' }]) {
    const r = await post(gz, { 'content-encoding': 'gzip', ...h });
    assert.equal(r.status, 415);
  }
});

test('over 1 MB needs a live credential; a small body never does', async () => {
  const big = JSON.stringify({ s: 'a'.repeat(2_000_000) });
  assert.equal((await post(JSON.stringify({ s: 'abc' }))).status, 200);
  for (const h of [{}, { 'x-api-key': 'nope' }, { 'x-api-key': 'dhk_user_off' }, { 'x-api-key': 'dhk_user_old' },
    { authorization: 'Bearer sess-old' }, { authorization: 'Bearer nope' }, { 'x-appcrane-service-token': 'nope' }]) {
    assert.equal((await post(big, h)).status, 413, JSON.stringify(h));
  }
  for (const h of [{ 'x-api-key': 'dhk_user_live' }, { 'x-api-key': 'dhk_mcp_live' }, { authorization: 'Bearer sess-live' }, { authorization: 'Bearer scim-live' }]) {
    const r = await post(big, h);
    assert.equal(r.status, 200, JSON.stringify(h));
    assert.equal((await r.json()).n, 2_000_000);
  }
  // No declared length: the parser counts, and the credential still decides.
  const chunked = (h) => fetch(base, { method: 'POST', duplex: 'half', body: new Blob([big]).stream(), headers: { 'content-type': 'application/json', ...h } });
  assert.equal((await chunked({})).status, 413);
  assert.equal((await chunked({ 'x-api-key': 'dhk_user_live' })).status, 200);
});

test('a credential AppCrane cannot check counts as none', () => {
  assert.equal(hasLiveCredential({ headers: { 'x-api-key': 'k' } }, { prepare() { throw new Error('locked'); } }), false);
});

test('server/index.js has no other global body parser that inflates', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../server/index.js', import.meta.url), 'utf8');
  assert.match(src, /app\.use\(createJsonBody\(\)\)/);
  assert.match(src, /express\.urlencoded\(\{ extended: true, inflate: false \}\)/);
  assert.doesNotMatch(src, /^app\.use\(express\.json\(/m);
});

test('an app that never stops answering a probe is cut off by size, and by time', async () => {
  let sent = 0;
  const url = await listen((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url === '/slow') { res.write('{'); return; }
    if (req.url === '/ok') return res.end('{"status":"ok"}');
    const chunk = Buffer.alloc(64 * 1024, 32);
    const more = () => { while (!res.destroyed && sent < 200e6) { sent += chunk.length; if (!res.write(chunk)) return res.once('drain', more); } res.end(); };
    more();
  });
  await assert.rejects(async () => (await fetchAppProbe(`${url}/flood`)).text(), /more than 1048576 bytes/);
  assert.ok(sent < 50e6, `the app was still being read after ${sent} bytes`);
  const t = Date.now();
  await assert.rejects(async () => (await fetchAppProbe(`${url}/slow`, { maxMs: 300 })).text(), { name: 'TimeoutError' });
  await assert.rejects(async () => (await fetchAppProbe(`${url}/slow`, { signal: AbortSignal.timeout(300) })).text(), { name: 'TimeoutError' });
  assert.ok(Date.now() - t < 5000);
  const ok = await fetchAppProbe(`${url}/ok`);
  assert.equal(ok.headers.get('content-type'), 'application/json');
  assert.deepEqual(await ok.json(), { status: 'ok' });
});

// ── a pushed repository ─────────────────────────────────────────────────────
const git = (args, { input } = {}) => execFileSync('git', [`--git-dir=${repo}`, ...args], {
  input, encoding: 'utf8', maxBuffer: 1 << 28,
  env: { PATH: process.env.PATH, HOME: ROOT, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t.invalid' },
}).trim();
const repo = join(ROOT, 'r.git');
execFileSync('git', ['init', '-q', '--bare', '-b', 'main', repo]);
const blob = (s) => git(['hash-object', '-w', '--stdin'], { input: s });
const tree = (entries) => git(['mktree'], { input: entries.map(([mode, type, sha, name]) => `${mode} ${type} ${sha}\t${name}\n`).join('') });
const commit = (t, ...parents) => git(['commit-tree', t, '-m', 'x', ...parents.flatMap((p) => ['-p', p])]);
const env = { PATH: process.env.PATH, HOME: ROOT, GIT_CONFIG_NOSYSTEM: '1' };
const scan = (tips, extra = {}) => secretEnvFilesInPush({ repo, tips, pushEnv: env, repoEnv: env, children: new Set(), ...extra });

test('directories that repeat one another are read once each, not once per path', async () => {
  // 20 entries, 12 levels: 20^12 paths, 13 directory objects.
  const leaf = blob('x');
  let t = tree(Array.from({ length: 20 }, (_, i) => ['100644', 'blob', leaf, `f${String(i).padStart(2, '0')}`]));
  for (let d = 0; d < 11; d++) t = tree(Array.from({ length: 20 }, (_, i) => ['040000', 'tree', t, `d${String(i).padStart(2, '0')}`]));
  const c = commit(t);
  const started = Date.now();
  assert.deepEqual(await scan([c]), []);
  assert.ok(Date.now() - started < 10_000);
  assert.equal(await hasTooManyFiles({ repo, tip: c, env, children: new Set(), limits: { timeoutMs: 60_000, maxFiles: 50_000 } }), true);
  const bad = commit(tree([['040000', 'tree', t, 'a'], ['040000', 'tree', tree([['100644', 'blob', leaf, '.env.local']]), 'web']]));
  assert.deepEqual(await scan([bad]), ['web/.env.local']);
});

test('a .env under any path or name is found; what the repository already holds under that name is not', async () => {
  const secret = blob('KEY=1\n');
  const clean = commit(tree([['100644', 'blob', secret, 'notes.txt'], ['100644', 'blob', secret, '.env.example']]));
  assert.deepEqual(await scan([clean]), []);
  // The same content beside it under a .env name.
  const copy = commit(tree([['100644', 'blob', secret, '.env'], ['100644', 'blob', secret, 'notes.txt']]), clean);
  assert.deepEqual(await scan([copy]), ['.env']);
  // A tag straight at a directory, with no commit.
  assert.deepEqual(await scan([tree([['100644', 'blob', secret, '.ENV']])]), ['.ENV']);
  // Already there (a repository older than the rule), unchanged in a new commit.
  git(['update-ref', 'refs/heads/main', copy]);
  const next = commit(tree([['100644', 'blob', secret, '.env'], ['100644', 'blob', blob('new'), 'notes.txt']]), copy);
  assert.deepEqual(await scan([next]), []);
  const changed = commit(tree([['100644', 'blob', blob('KEY=2\n'), '.env']]), copy);
  assert.deepEqual(await scan([changed]), ['.env']);
  assert.equal(await hasTooManyFiles({ repo, tip: next, env, children: new Set() }), false);
});

test('a scan that runs out of time or meets an oversized directory throws', async () => {
  const t = commit(tree([['100644', 'blob', blob('q'), 'a'.repeat(200)]]));
  await assert.rejects(scan([t], { limits: { timeoutMs: 60_000, maxTreeBytes: 100 } }), /too large/);
  await assert.rejects(scan(['f'.repeat(40)]), /could not list|missing/);
});

test('directory and submodule entries named .env are not files', () => {
  const e = (mode, name) => Buffer.concat([Buffer.from(`${mode} ${name}\0`), Buffer.alloc(20, 7)]);
  assert.deepEqual(secretEntriesIn(Buffer.concat([e('40000', '.env'), e('160000', '.env.d'), e('120000', '.env.link'), e('100644', '.envrc')])).map((x) => x.name), ['.env.link', '.envrc']);
});
