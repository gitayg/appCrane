import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, existsSync, statSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { execFileSync } from 'child_process';
import http from 'http';
import crypto from 'crypto';
import express, { Router } from 'express';

// appcrane_stage_upload_url + PUT /api/stage/upload (services/stageUpload.js).
// The harness mounts the route the way server/index.js does: before both
// global body parsers, and before a router with a pathless requireAuth at
// '/api' (the trap test/crash-route-order.test.js describes). The order in
// index.js itself is asserted at the end.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-upurl-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.STAGED_MAX_BYTES = String(256 * 1024);

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { getNextSlot } = await import('../server/services/portAllocator.js');
const { requireAuth } = await import('../server/middleware/auth.js');
const { errorHandler } = await import('../server/utils/errors.js');
const stageRoutes = await import('../server/routes/stageUpload.js');
const { sweepUploadTokens } = await import('../server/services/stageUpload.js');
const lg = await import('../server/services/localGit.js');
const { callTool } = await import('../server/services/mcpTools.js');

const gated = Router();
gated.use(requireAuth);
gated.get('/whatever', (req, res) => res.json({}));

const app = express();
app.use('/api/stage', stageRoutes.default);
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true }));
app.use('/api', gated);
app.use(errorHandler);
const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
const PORT = server.address().port;
const BASE = `http://127.0.0.1:${PORT}`;

after(async () => {
  server.close();
  try { (await import('../server/services/healthChecker.js')).stopHealthChecker(); } catch (_) {}
  rmSync(ROOT, { recursive: true, force: true });
});

let n = 0;
function mkUser() {
  n++;
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,'user',?,1,'human')")
    .run(`u${n}`, `u${n}@example.test`, hashApiKey(generateApiKey('dhk_user'))).lastInsertRowid;
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}
const owner = mkUser();
const outsider = mkUser();
const owner2 = mkUser();
await lg.createAppRepo('upl');
db.prepare("INSERT INTO apps (name, slug, slot, source_type, repo_backend, branch) VALUES ('upl','upl',?,'managed','local','main')").run(getNextSlot(db));
db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES ('two','two',?,'upload')").run(getNextSlot(db));
const theApp = db.prepare("SELECT * FROM apps WHERE slug = 'upl'").get();
const app2 = db.prepare("SELECT * FROM apps WHERE slug = 'two'").get();
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(theApp.id, owner.id);
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(app2.id, owner2.id);

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const unwrap = (r) => JSON.parse(r.content[0].text);
const issue = async (bytes, over = {}, who = owner) => unwrap(await callTool(who, 'appcrane_stage_upload_url', {
  slug: 'upl', filename: 'data.json', size: bytes.length, sha256: sha(bytes), ...over,
}));
async function put(path, token, body, headers = {}) {
  const h = { ...headers };
  if (token) h.Authorization = `Bearer ${token}`;
  const r = await fetch(BASE + path, { method: 'PUT', body, headers: h });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch (_) {}
  return { status: r.status, json };
}
const upload = (token, body, headers) => put('/api/stage/upload', token, body, headers);
const stagedRows = () => db.prepare('SELECT COUNT(*) c FROM staged_files').get().c;

test('the tool returns a fixed URL, the token only in the header and the curl, and stores only its hash', async () => {
  const bytes = Buffer.from('{"a":1}');
  const out = await issue(bytes);
  assert.match(out.token, /^[A-Za-z0-9_-]{43}$/, '32 random bytes, base64url');
  assert.equal(new URL(out.url).pathname, '/api/stage/upload');
  assert.equal(new URL(out.url).search, '');
  assert.ok(!out.url.includes(out.token));
  assert.match(out.curl, /^curl --fail-with-body -sS -X PUT -H "Authorization: Bearer [A-Za-z0-9_-]{43}" .*--data-binary @<file> \S+\/api\/stage\/upload$/);
  assert.match(out.staged_token, /^[A-Za-z0-9_-]{22}$/);
  const row = db.prepare('SELECT * FROM stage_upload_tokens WHERE staged_token = ?').get(out.staged_token);
  assert.equal(row.token_hash, sha(out.token));
  assert.ok(!JSON.stringify(row).includes(out.token), 'the plain token is stored nowhere');
  assert.equal(row.user_id, owner.id);
  assert.equal(row.app_id, theApp.id);
  const ttl = Date.parse(row.expires_at.replace(' ', 'T') + 'Z') - Date.now();
  assert.ok(ttl > 9 * 60_000 && ttl <= 10 * 60_000, `expiry ${row.expires_at}`);
});

test('the tool applies the staging checks: app access, read-only key, .env name, size cap, hex sha256', async () => {
  const b = Buffer.from('x');
  await assert.rejects(issue(b, {}, outsider), /Forbidden/);
  await assert.rejects(issue(b, { slug: 'two' }), /Forbidden/, 'an owner of one app cannot stage for another');
  await assert.rejects(callTool(owner, 'appcrane_stage_upload_url', { slug: 'upl', filename: 'a', size: 1, sha256: sha(b) }, { id: 9, read_only: 1 }), /read-only/);
  await assert.rejects(issue(b, { filename: '.env.production' }), /\.env files are not staged/);
  await assert.rejects(issue(b, { size: 256 * 1024 + 1 }), /exceeds the 262144-byte staging limit/);
  await assert.rejects(issue(b, { sha256: 'abc' }), /sha256 must be/);
  const odd = await issue(b, { filename: '../../etc/pass wd' });
  assert.equal(odd.filename, '.._.._etc_pass_wd', 'same sanitizer as the chunked upload');
});

test('happy path, no cookie: raw bytes in, a 0600 staged file out, taken by appcrane_push_to_managed_app', async () => {
  const bytes = crypto.randomBytes(100 * 1024);
  const out = await issue(bytes, { filename: 'blob.bin' });
  // curl --data-binary without -H sends x-www-form-urlencoded: the bytes must still arrive raw.
  const r = await upload(out.token, bytes, { 'Content-Type': 'application/x-www-form-urlencoded' });
  assert.equal(r.status, 201, JSON.stringify(r.json));
  assert.equal(r.json.staged_token, out.staged_token);
  assert.equal(r.json.sha256, sha(bytes));
  const row = db.prepare('SELECT * FROM staged_files WHERE token = ?').get(out.staged_token);
  assert.equal(row.user_id, owner.id);
  assert.equal(row.scratch_path, join(ROOT, 'staged', out.staged_token, 'blob.bin'));
  assert.equal(statSync(row.scratch_path).mode & 0o777, 0o600);
  assert.equal(statSync(dirname(row.scratch_path)).mode & 0o777, 0o700);
  assert.equal(sha(readFileSync(row.scratch_path)), sha(bytes));

  const audit = db.prepare("SELECT user_id, app_id, detail FROM audit_log WHERE action = 'file-stage' ORDER BY id DESC LIMIT 1").get();
  assert.equal(audit.user_id, owner.id);
  assert.equal(audit.app_id, theApp.id);
  assert.deepEqual(JSON.parse(audit.detail), { filename: 'blob.bin', bytes: bytes.length, sha256: sha(bytes), via: 'upload-url' });
  const allAudit = db.prepare('SELECT detail FROM audit_log').all().map((x) => x.detail).join('\n');
  assert.ok(!allAudit.includes(out.token), 'the token reached the audit log');

  await callTool(owner, 'appcrane_push_to_managed_app',
    { slug: 'upl', files: [{ path: 'assets/blob.bin', staged_token: r.json.staged_token }], message: 'add blob' }, { id: 1 });
  const landed = execFileSync('git', [`--git-dir=${lg.repoPath('upl')}`, 'cat-file', 'blob', 'refs/heads/main:assets/blob.bin'],
    { env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }, maxBuffer: 1 << 24 });
  assert.equal(sha(landed), sha(bytes));
});

test('wrong hash: 400 SHA256_MISMATCH, nothing staged, nothing left on disk', async () => {
  const bytes = Buffer.from('the real bytes');
  const out = await issue(bytes);
  const before = stagedRows();
  const tampered = Buffer.from(bytes); tampered[0] ^= 1;
  const r = await upload(out.token, tampered);
  assert.equal(r.status, 400);
  assert.equal(r.json.error.code, 'SHA256_MISMATCH');
  assert.equal(stagedRows(), before);
  assert.equal(existsSync(join(ROOT, 'staged', out.staged_token)), false);
});

test('oversize: refused with a Content-Length above the declared size, and mid-stream without one', async () => {
  const bytes = Buffer.from('small');
  const a = await issue(bytes);
  const r = await upload(a.token, Buffer.concat([bytes, Buffer.from('more')]));
  assert.equal(r.status, 400);
  assert.equal(r.json.error.code, 'SIZE_MISMATCH');

  const big = crypto.randomBytes(64 * 1024);
  const b = await issue(big);
  const res = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: PORT, method: 'PUT', path: '/api/stage/upload',
      headers: { Authorization: `Bearer ${b.token}`, 'Transfer-Encoding': 'chunked' } }, (rs) => {
      let body = ''; rs.on('data', (c) => { body += c; }); rs.on('end', () => resolve({ status: rs.statusCode, body }));
    });
    req.on('error', reject);
    req.write(big);
    req.write(Buffer.alloc(32 * 1024));
    req.end();
  });
  assert.equal(res.status, 400);
  assert.match(res.body, /more than the declared 65536 bytes/);
  assert.equal(existsSync(join(ROOT, 'staged', b.staged_token)), false);
  assert.equal(db.prepare('SELECT COUNT(*) c FROM staged_files WHERE token = ?').get(b.staged_token).c, 0);
});

test('a short body is refused as a size mismatch', async () => {
  const bytes = Buffer.from('0123456789');
  const out = await issue(bytes);
  const r = await upload(out.token, bytes.subarray(0, 5));
  assert.equal(r.status, 400);
  assert.equal(r.json.error.code, 'SIZE_MISMATCH');
});

test('reuse: the token works once; a second PUT gets the same 401 as an unknown token', async () => {
  const bytes = Buffer.from('once');
  const out = await issue(bytes);
  assert.equal((await upload(out.token, bytes)).status, 201);
  const again = await upload(out.token, bytes);
  const unknown = await upload(crypto.randomBytes(32).toString('base64url'), bytes);
  assert.equal(again.status, 401);
  assert.deepEqual(again.json, unknown.json);
});

test('a failed upload spends the token too', async () => {
  const bytes = Buffer.from('spent');
  const out = await issue(bytes);
  assert.equal((await upload(out.token, Buffer.from('wrong'))).status, 400);
  assert.equal((await upload(out.token, bytes)).status, 401);
});

test('concurrent PUTs with one token: exactly one is accepted', async () => {
  const bytes = crypto.randomBytes(8 * 1024);
  const out = await issue(bytes);
  const rs = await Promise.all(Array.from({ length: 6 }, () => upload(out.token, bytes)));
  assert.deepEqual(rs.map((r) => r.status).sort(), [201, 401, 401, 401, 401, 401]);
});

test('expired: 401, same answer as unknown', async () => {
  const bytes = Buffer.from('late');
  const out = await issue(bytes);
  db.prepare("UPDATE stage_upload_tokens SET expires_at = datetime('now', '-1 second') WHERE staged_token = ?").run(out.staged_token);
  const r = await upload(out.token, bytes);
  assert.equal(r.status, 401);
  assert.equal(r.json.error.code, 'UPLOAD_TOKEN_INVALID');
  assert.equal(existsSync(join(ROOT, 'staged', out.staged_token)), false);
});

test('token in the query string: refused without reading or spending it; the header still works after', async () => {
  const bytes = Buffer.from('query');
  const out = await issue(bytes);
  const q = await put(`/api/stage/upload?token=${out.token}`, null, bytes);
  assert.equal(q.status, 400);
  assert.equal(q.json.error.code, 'QUERY_NOT_ALLOWED');
  const both = await put(`/api/stage/upload?x=1`, out.token, bytes);
  assert.equal(both.status, 400);
  assert.equal(db.prepare('SELECT used_at FROM stage_upload_tokens WHERE staged_token = ?').get(out.staged_token).used_at, null);
  assert.equal((await upload(out.token, bytes)).status, 201);
});

test('other users: a staged file from this route is not usable by anyone else', async () => {
  const bytes = Buffer.from('mine');
  const out = await issue(bytes);
  assert.equal((await upload(out.token, bytes)).status, 201);
  await assert.rejects(callTool(owner2, 'appcrane_deploy_artifact', { slug: 'two', token: out.staged_token }),
    /owned by a different user/);
  await assert.rejects(callTool(owner2, 'appcrane_push_staged_file', { slug: 'two', token: out.staged_token, dest: '/data/x' }),
    /owned by a different user/);
});

test('a large file typed out in parts is refused at its first part and pointed at the faster ways', async () => {
  const chunk = (over) => callTool(owner, 'appcrane_managed_push_chunk', { slug: 'upl', path: 'page.html', session: 'big', part: 1, of: 11, content: 'x'.repeat(22 * 1024), ...over });
  const kept = (s) => db.prepare('SELECT COUNT(*) c FROM managed_push_chunks WHERE session = ?').get(s).c;
  for (const over of [{}, { of: 9, content: 'x' }, { of: 3, content: 'x'.repeat(48 * 1024) }]) {
    const err = await chunk(over).then(() => null, (e) => e);
    assert.ok(err, 'refused');
    for (const name of ['appcrane_managed_patch', 'appcrane_upload_file', 'appcrane_stage_upload_url', 'appcrane_stage_from_url', 'no_faster_way']) assert.ok(err.message.includes(name), name);
    assert.equal(kept('big'), 0);
  }
  await chunk({ session: 'small', of: 2, content: 'x'.repeat(48 * 1024) });
  assert.equal(kept('small'), 1);
  await chunk({ no_faster_way: true });
  assert.equal(kept('big'), 1, 'an agent with no other way can go on');
  await chunk({ part: 2 });
  assert.equal(kept('big'), 2, 'a session under way is not cut off');
});

test('the way it points at works for a 244 KB page: one upload, one push, the same bytes in the repository', async () => {
  const bytes = Buffer.from('<p>caf\u00e9</p>\n'.repeat(16_000)).subarray(0, 244_000);
  const out = await issue(bytes, { filename: 'page.html' });
  assert.equal((await upload(out.token, bytes)).status, 201);
  const pushed = unwrap(await callTool(owner, 'appcrane_push_to_managed_app', { slug: 'upl', files: [{ path: 'page.html', staged_token: out.staged_token }] }));
  assert.equal(pushed.files[0].sha256, sha(bytes));
});

test('no header, a cookie, or an API key is not a credential here', async () => {
  const bytes = Buffer.from('nocred');
  const out = await issue(bytes);
  assert.equal((await upload(null, bytes)).status, 401);
  assert.equal((await upload(null, bytes, { 'X-API-Key': out.token })).status, 401);
  assert.equal((await upload(null, bytes, { Cookie: `appcrane_session=${out.token}` })).status, 401);
  assert.equal((await upload(out.token, bytes)).status, 201);
});

test('a deactivated user cannot use a token issued before', async () => {
  const u = mkUser();
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(theApp.id, u.id);
  const bytes = Buffer.from('gone');
  const out = await issue(bytes, {}, u);
  db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(u.id);
  assert.equal((await upload(out.token, bytes)).status, 401);
});

test('per-address rate limit', async () => {
  stageRoutes.resetStageUploadRateLimit();
  const codes = [];
  for (let i = 0; i < stageRoutes.RATE.perIp + 1; i++) codes.push((await upload('x', Buffer.from('x'))).status);
  assert.equal(codes.at(-1), 429);
  assert.equal(codes.filter((c) => c === 429).length, 1);
  stageRoutes.resetStageUploadRateLimit();
});

test('sweep: old token rows go, and a claimed upload that never staged leaves no directory', async () => {
  const bytes = Buffer.from('orphan');
  const out = await issue(bytes);
  db.prepare("UPDATE stage_upload_tokens SET expires_at = datetime('now', '-2 hours'), used_at = datetime('now') WHERE staged_token = ?").run(out.staged_token);
  const { mkdirSync, writeFileSync } = await import('fs');
  mkdirSync(join(ROOT, 'staged', out.staged_token), { recursive: true });
  writeFileSync(join(ROOT, 'staged', out.staged_token, 'data.json'), 'partial');
  assert.ok(sweepUploadTokens() >= 1);
  assert.equal(existsSync(join(ROOT, 'staged', out.staged_token)), false);
  assert.equal(db.prepare('SELECT COUNT(*) c FROM stage_upload_tokens WHERE staged_token = ?').get(out.staged_token).c, 0);
});

test('server/index.js mounts it before both body parsers and before every pathless-auth /api router', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const src = readFileSync(join(root, 'server/index.js'), 'utf8');
  const at = src.indexOf("app.use('/api/stage', stageUploadRoutes)");
  assert.ok(at > 0, 'stage upload route not mounted');
  assert.ok(at < src.indexOf('app.use(createJsonBody('), 'mounted after express.json');
  assert.ok(at < src.indexOf('app.use(express.urlencoded('), 'mounted after express.urlencoded');
  const re = /^import (\w+) from '\.\/routes\/([\w-]+)\.js';$/gm;
  let checked = 0;
  for (const [, name, file] of src.matchAll(re)) {
    let body = '';
    try { body = readFileSync(join(root, 'server/routes', `${file}.js`), 'utf8'); } catch (_) { continue; }
    if (!/router\.use\(\s*require(Auth|Admin|PlatformAdmin)\b/.test(body)) continue;
    const m = new RegExp(`app\\.use\\(\\s*'/api'\\s*,\\s*${name}\\b`).exec(src);
    if (!m) continue;
    checked += 1;
    assert.ok(at < m.index, `${name} is mounted at '/api' before the stage upload route`);
  }
  assert.ok(checked >= 2);
});
