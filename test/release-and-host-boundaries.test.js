// What an app's files, image names and data may do on the server itself.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, readFileSync, writeFileSync, existsSync, symlinkSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import express from 'express';

const ROOT = mkdtempSync(join(tmpdir(), 'crane-hostb-'));
process.env.DATA_DIR = join(ROOT, 'data');
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
mkdirSync(process.env.DATA_DIR);
// docker: every call is recorded; an inspect of appcrane-labelled/base answers
// with AppCrane's label, one of gone/base fails, and `run` reports a full disk
// only when asked to.
const BIN = join(ROOT, 'bin');
const CALLS = join(ROOT, 'calls');
mkdirSync(BIN);
writeFileSync(CALLS, '');
writeFileSync(join(BIN, 'docker'), `#!/bin/sh
echo "$*" >> "${CALLS}"
case "$*" in
  *gone/base*) echo "no such image" >&2; exit 1;;
  *relabelled/base*Labels*) echo 'null|{"appcrane":"true"}';;
  *Labels*) echo 'null|null';;
esac
exit 0
`, { mode: 0o755 });
process.env.PATH = `${BIN}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey, hashPassword } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const APP = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch) VALUES ('hb','hb',1962,'upload','main')").run().lastInsertRowid);
(await import('../server/services/uploadConversion.js')).markKeptUpload(db, { id: APP, slug: 'hb' });
const key = generateApiKey('dhk_user');
const OWNER = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,password_hash) VALUES ('o','o@t.test','user',1,?,?)").run(hashApiKey(key), hashPassword('correct horse battery')).lastInsertRowid);
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(APP, OWNER);
const { stopHealthChecker } = await import('../server/services/healthChecker.js');
const http = express();
http.use(express.json());
http.use('/api/apps', (await import('../server/routes/backups.js')).default);
http.use('/api/identity/mfa', (await import('../server/routes/mfa.js')).default);
http.use(errorHandler);
const server = await new Promise((r) => { const s = http.listen(0, '127.0.0.1', () => r(s)); });
const post = async (p, body = {}) => {
  const r = await fetch(`http://127.0.0.1:${server.address().port}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': key }, body: JSON.stringify(body) });
  return { status: r.status, body: await r.json() };
};
after(() => { stopHealthChecker(); server.closeAllConnections(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });

// A release whose git configuration would start a program when git needs an
// object it does not have.
function plantRepo(gitDir, marker) {
  mkdirSync(join(gitDir, 'objects'), { recursive: true });
  mkdirSync(join(gitDir, 'refs/heads'), { recursive: true });
  writeFileSync(join(gitDir, 'HEAD'), 'ref: refs/heads/main\n');
  writeFileSync(join(gitDir, 'refs/heads/main'), `${'1'.repeat(40)}\n`);
  writeFileSync(join(gitDir, 'config'), `[core]\n repositoryformatversion = 1\n[extensions]\n partialClone = origin\n[remote "origin"]\n promisor = true\n url = ext::touch ${marker}\n[protocol "ext"]\n allow = always\n`);
}

test('reading a release never starts what its git configuration names', async () => {
  const { ensureCodebaseContext } = await import('../server/services/appstudio/contextBuilder.js');
  const control = join(ROOT, 'control');
  plantRepo(join(control, '.git'), join(ROOT, 'ran-control'));
  try { execFileSync('git', ['-c', `safe.directory=${control}`, 'ls-tree', '-r', 'HEAD'], { cwd: control, stdio: 'pipe' }); } catch (_) { /* it has no objects */ }
  assert.ok(existsSync(join(ROOT, 'ran-control')), 'the planted repository does work on plain git');
  for (const [name, at] of [['dotgit', '.git'], ['bare', '.']]) {
    const rel = join(ROOT, name);
    const marker = join(ROOT, `ran-${name}`);
    mkdirSync(rel);
    plantRepo(join(rel, at), marker);
    writeFileSync(join(rel, 'index.js'), 'x');
    await ensureCodebaseContext('hb', rel).catch(() => {}); // no agent image here
    assert.ok(!existsSync(marker), `${name}: the release's git configuration ran a program`);
  }
});

test('an uploaded bundle keeps no .git', async () => {
  const src = join(ROOT, 'bundle');
  plantRepo(join(src, '.git'), join(ROOT, 'ran-bundle'));
  mkdirSync(join(src, 'sub/.GIT'), { recursive: true });
  writeFileSync(join(src, 'sub/.GIT/config'), 'x');
  writeFileSync(join(src, '.gitignore'), 'node_modules');
  writeFileSync(join(src, 'index.js'), 'x');
  const tar = join(ROOT, 'bundle.tar.gz');
  execFileSync('tar', ['-czf', tar, '-C', src, '.']);
  const { deployArtifact } = await import('../server/services/artifactDeploy.js');
  const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(APP);
  const { releaseDir } = await deployArtifact({ app, env: 'sandbox', filePath: tar, filename: 'bundle.tar.gz', userId: OWNER });
  assert.ok(existsSync(join(releaseDir, '.gitignore')) && existsSync(join(releaseDir, 'index.js')));
  assert.ok(!existsSync(join(releaseDir, '.git')) && !existsSync(join(releaseDir, 'sub/.GIT')), 'a .git was kept');
});

test('copy-data: the server itself writes nothing into the sandbox tree', async () => {
  const shared = (env) => join(process.env.DATA_DIR, 'apps', 'hb', env, 'shared', 'data');
  mkdirSync(shared('production'), { recursive: true });
  mkdirSync(shared('sandbox'), { recursive: true });
  const outside = join(ROOT, 'outside');
  writeFileSync(outside, 'untouched');
  writeFileSync(join(shared('production'), 'f'), 'payload');
  symlinkSync(outside, join(shared('sandbox'), 'f'));
  // rsync that fails, as on a server without it.
  writeFileSync(join(BIN, 'rsync'), '#!/bin/sh\nexit 23\n', { mode: 0o755 });
  writeFileSync(CALLS, '');
  const r = await post('/api/apps/hb/copy-data');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(readFileSync(outside, 'utf8'), 'untouched', 'the copy followed a link out of the sandbox');
  const run = readFileSync(CALLS, 'utf8').split('\n').find((l) => l.startsWith('run '));
  assert.match(run, /--network none .*--cap-drop ALL .*source=[^ ]*production\/shared\/data,target=\/from,readonly --mount type=bind,source=[^ ]*sandbox\/shared\/data,target=\/to /);
});

test('image names that only look foreign are refused', async () => {
  const { dockerfileImages } = await import('../server/services/imageRefGuard.js');
  for (const df of [
    'FROM 3f2a', 'FROM 3f2a9c1', 'FROM sha256:3f2a', 'FROM node:24\nCOPY --from=9ab1 / /x',
    'FROM appcr\\\nane-theirs-production:abc', 'FROM node:24\nCOPY --from=appcra\\\nne-theirs-production:abc / /x',
    'ARG APP_BASE_PATH\nFROM ${APP_BASE_PATH:+appcrane-theirs-}production:abc',
    'ARG PUBLIC_URL\nARG P=$PUBLIC_URL\nFROM ${P:+appcrane-theirs-}production:abc',
    'ARG http_proxy\nFROM ${http_proxy:+appcrane-theirs-}production:abc',
  ]) assert.ok(dockerfileImages(df).errors.length, `accepted: ${df}`);
  for (const df of [
    'FROM node:24 \\\n  AS build\nRUN a \\\n  && b\nFROM nginx\nCOPY --from=build /a /a',
    'ARG BUILDER=node:24\nFROM ${BUILDER:-node:22}', 'FROM --platform=$BUILDPLATFORM golang:1.26 AS b\nFROM base-$TARGETARCH',
    'FROM cafe/app:1', 'FROM node@sha256:' + 'a'.repeat(64),
  ]) assert.deepEqual(dockerfileImages(df).errors, [], df);
});

test('an image with AppCrane\'s label is refused under any name, and a base that cannot be read stops the build', async () => {
  const { buildImage } = await import('../server/services/docker.js');
  const build = (df) => {
    const dir = mkdtempSync(join(ROOT, 'ctx-'));
    writeFileSync(join(dir, 'Dockerfile'), df);
    writeFileSync(CALLS, '');
    return buildImage({ slug: 'hb', env: 'sandbox', contextDir: dir, commitHash: 'abc', appDockerfile: true });
  };
  const built = () => readFileSync(CALLS, 'utf8').split('\n').some((l) => l.startsWith('build '));
  await assert.rejects(build('FROM relabelled/base:1'), /an image AppCrane built for an app/);
  assert.ok(!built());
  await assert.rejects(build('FROM node:24\nCOPY --from=relabelled/base:1 / /x'), /an image AppCrane built for an app/);
  assert.ok(!built());
  await assert.rejects(build('FROM gone/base:1'), /cannot read the base image gone\/base:1/);
  assert.ok(!built());
  await build('FROM node:24');
  assert.ok(built());
});

test('a nixpacks file cannot write files on the server or hide a value', async () => {
  const { nixpacksFileReason } = await import('../server/services/imageRefGuard.js');
  for (const t of [
    '[staticAssets]\n"/etc/x" = "y"', '{"staticAssets":{"../../x":"y"}}', '[static_assets]\na = "b"',
    '[build]\nbuildImage = """\nappcrane-theirs-production:abc"""', '[phases.build]\ncmds = ["true\\nCOPY --from=3f2a / /x"]',
    '[phases.build]\ncmds = ["COPY --from=appcrane-theirs-production:abc / /x"]', '[build]\nbuildImage = "3f2a"',
  ]) assert.ok(nixpacksFileReason(t), `accepted: ${t}`);
  for (const t of ['[phases.build]\ncmds = ["npm run build", "echo a\\\\nb"]', '{"phases":{"setup":{"nixPkgs":["...","ffmpeg"]}}}']) assert.equal(nixpacksFileReason(t), null, t);
});

test('with dual approval on, no file is pushed into production\'s code', async () => {
  const { callTool } = await import('../server/services/mcpTools.js');
  const { setDualApproval } = await import('../server/services/productionApproval.js');
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(OWNER);
  const push = (env, dest) => callTool(user, 'appcrane_push_staged_file', { slug: 'hb', env, token: 'none', dest });
  await assert.rejects(push('production', '/app/x.js'), /staged file not found/);
  setDualApproval(db, db.prepare('SELECT * FROM apps WHERE id = ?').get(APP), true, OWNER);
  await assert.rejects(push('production', '/app/x.js'), /need approval from an app owner and a platform admin/);
  for (const [env, dest] of [['production', '/data/x'], ['sandbox', '/app/x.js']]) await assert.rejects(push(env, dest), /staged file not found/);
});

test('wrong passwords in the two-factor settings lock like wrong passwords at sign-in', async () => {
  const seen = [];
  for (let i = 0; i < 30 && seen.at(-1) !== 429; i++) seen.push((await post('/api/identity/mfa/setup', { password: `wrong ${i}` })).status);
  assert.equal(seen.at(-1), 429, `never locked: ${seen.join(' ')}`);
  assert.equal(seen[0], 403);
  assert.equal((await post('/api/identity/mfa/setup', { password: 'correct horse battery' })).status, 429, 'the lock also covers the right password');
});
