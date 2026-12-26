import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync } from 'child_process';

// One preview through the real deployer and a real container: a pushed branch of
// a Crane-hosted app answers on its own port, a second push replaces it, and
// removing it leaves no container, image or files.

const IMAGE = 'busybox:latest';
const docker = (...a) => execFileSync('docker', a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 }).trim();
let skip = false;
try { docker('info'); try { docker('image', 'inspect', IMAGE); } catch { docker('pull', '-q', IMAGE); } } catch (e) { skip = `Docker or ${IMAGE} is not available`; }

const ROOT = mkdtempSync(join(tmpdir(), 'crane-previews-live-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', 'runc') ON CONFLICT(key) DO UPDATE SET value = 'runc'").run();

const slug = `pvlive${process.pid}`;
const name = `appcrane-${slug}-br-blue-sandbox`;
after(() => { try { docker('rm', '-f', name); } catch { /* gone */ } });

test('a pushed branch runs in its own container and leaves nothing behind', { skip, timeout: 200000 }, async () => {
  const pv = await import('../server/services/previews/index.js');
  const store = await import('../server/services/previews/store.js');
  const lg = await import('../server/services/localGit.js');
  const { pushFilesToManagedRepo } = await import('../server/services/managedRepo.js');
  const { getPortsForSlot } = await import('../server/services/portAllocator.js');
  pv._setPreviewDepsForTests({ reloadCaddy: () => {} });

  const uid = Number(db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES ('o','o@t.test','user',1,'human')").run().lastInsertRowid);
  const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch,created_by) VALUES (?,?,?,'managed','local','main',?)").run(slug, slug, 720 + (process.pid % 150), uid).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, uid);
  const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);
  await lg.createAppRepo(slug);
  const files = (text) => [
    { path: 'Dockerfile', content: `FROM ${IMAGE}\nRUN mkdir -p /w/api && echo '{"status":"ok","version":"1.0.0"}' > /w/api/health\nCOPY page.txt /w/page.txt\nEXPOSE 3000\nCMD ["httpd","-f","-p","3000","-h","/w"]\n`, encoding: 'utf-8' },
    { path: 'deployhub.json', content: JSON.stringify({ name: slug, version: '1.0.0', be: { health: '/api/health' } }), encoding: 'utf-8' },
    { path: 'page.txt', content: text, encoding: 'utf-8' },
  ];
  await pushFilesToManagedRepo(app, files('main'), { branch: 'main', message: 'main', deployOnPush: false });
  store.savePreviewSettings(appId, { enabled: true }, uid);

  const bare = lg.repoPath(slug);
  const env = { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' };
  const wt = mkdtempSync(join(tmpdir(), 'crane-previews-live-wt-'));
  const git = (...a) => execFileSync('git', a, { cwd: wt, env, stdio: 'pipe' }).toString().trim();
  git('clone', '-q', bare, '.'); git('checkout', '-q', '-b', 'blue');
  const push = async (text) => {
    execFileSync('sh', ['-c', `printf %s "${text}" > page.txt`], { cwd: wt });
    git('commit', '-qam', text); git('push', '-q', 'origin', 'blue');
    const r = await pv.onLocalBranchPush(app, { branch: 'blue', sha: git('rev-parse', 'HEAD'), userId: uid });
    await pv.startPump();
    return r;
  };
  const row = () => store.previewsOfParent(appId)[0];

  assert.equal((await push('blue one')).action, 'created');
  assert.equal(row().status, 'live', `${row().error}\n${db.prepare('SELECT log FROM deployments ORDER BY id DESC').get()?.log}`);
  const child = db.prepare('SELECT * FROM apps WHERE id = ?').get(row().app_id);
  const page = async () => (await fetch(`http://127.0.0.1:${getPortsForSlot(child.slot).sand_be}/page.txt`)).text();
  assert.equal(await page(), 'blue one');
  await push('blue two');
  assert.equal(await page(), 'blue two');

  await pv.closePreview(row(), { why: 'test' });
  assert.equal(row(), undefined);
  assert.equal(docker('ps', '-aq', '--filter', `name=${name}`), '');
  assert.equal(docker('images', '-q', '--filter', `reference=*${child.slug}*`), '');
  assert.equal(existsSync(join(ROOT, 'apps', child.slug)), false);
});
