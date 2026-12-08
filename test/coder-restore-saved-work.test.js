import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync, readFileSync, chmodSync, unlinkSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { WORKSPACE_DOCKER_PRELUDE } from './fixtures/workspaceDockerShim.js';

// A coder session's saved work (agent/<userId>/<sessionId> in a Crane-hosted
// app's managed repo) comes back into the next workspace of the SAME user as
// uncommitted changes on top of the fresh clone: the Changes tab lists them,
// nothing is committed, and the saved branch stays. Real bare repo and real
// host git; only Docker is a shim (the workspace git it runs is played on the
// host by workspace-docker-shim.mjs).

const ROOT = mkdtempSync(join(tmpdir(), 'crane-restore-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'r'.repeat(64);
process.env.LOG_LEVEL = 'error';

const BIN = join(ROOT, 'bin');
mkdirSync(BIN, { recursive: true });
writeFileSync(join(BIN, 'docker'), `#!/bin/sh
${WORKSPACE_DOCKER_PRELUDE}
case "$1" in
  run)     echo c0ffee000000c0ffee000000c0ffee000000c0ffee000000c0ffee000000c0ff ;;
  image)   echo 7 ;;
  inspect) echo true ;;
esac
exit 0
`);
chmodSync(join(BIN, 'docker'), 0o755);
process.env.PATH = `${BIN}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
getDb().prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();
const db = getDb();
const { getNextSlot } = await import('../server/services/portAllocator.js');
const lg = await import('../server/services/localGit.js');
const appContainer = await import('../server/services/builder/appContainer.js');
const { listWorkspaceChanges } = await import('../server/services/builder/gitOps.js');

after(async () => {
  try { (await import('../server/services/healthChecker.js')).stopHealthChecker(); } catch (_) {}
  rmSync(ROOT, { recursive: true, force: true });
});

const CLEAN = { PATH: process.env.PATH, LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
const IDENT = { GIT_AUTHOR_NAME: 'agent', GIT_AUTHOR_EMAIL: 'agent@example.invalid', GIT_COMMITTER_NAME: 'agent', GIT_COMMITTER_EMAIL: 'agent@example.invalid' };
const bareGit = (slug, args, input) => execFileSync('git', [`--git-dir=${lg.repoPath(slug)}`, ...args], { env: { ...CLEAN, ...IDENT }, input }).toString('utf8').trim();
const wsGit = (dir, args) => execFileSync('git', ['-C', dir, ...args], { env: { ...CLEAN, ...IDENT } }).toString('utf8').trim();
const refsIn = (slug) => bareGit(slug, ['for-each-ref', '--format=%(refname)']).split('\n').filter(Boolean);
// What git sees in the workspace, without AppCrane's own .appcrane/ scaffolding.
// core.fileMode=false because cloneWorkspace's chmod 777 flips every mode bit.
const statusOf = (dir) => execFileSync('git', ['-C', dir, '-c', 'core.fileMode=false', 'status', '--porcelain', '--untracked-files=all'], { env: CLEAN })
  .toString('utf8').split('\n').filter((l) => l && !l.includes('.appcrane/'));

let nextUser = 0;
function userRow() {
  const n = ++nextUser;
  return db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,'platform_admin',?,1,'human')")
    .run(`r${n}`, `r${n}@example.com`, `rhash-${n}`).lastInsertRowid;
}

const TEN = Array.from({ length: 10 }, (_, i) => `${i + 1}`).join('\n') + '\n';

async function craneApp(slug) {
  await lg.createAppRepo(slug);
  db.prepare("INSERT INTO apps (name, slug, slot, source_type, repo_backend, branch) VALUES (?,?,?, 'managed', 'local', 'main')")
    .run(slug, slug, getNextSlot(db));
  await lg.pushFilesToManagedRepo(slug, [
    { path: 'a.txt', content: TEN },
    { path: 'gone.txt', content: 'to be deleted\n' },
    { path: 'CLAUDE.md', content: '# notes\n' },
  ], { message: 'seed', deployOnPush: false });
  return db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
}

/** A session start: getOrCreate the way builderSession calls it, with what it restored. */
async function start(app, userId) {
  let restored;
  const c = await appContainer.getOrCreate(app, null, { userId, restore: true, onRestore: (r) => { restored = r; } });
  const sid = `sess-${app.slug}-${userId}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  db.prepare(`INSERT INTO coder_sessions (id, app_slug, user_id, branch_name, status, container_id, workspace_dir)
              VALUES (?,?,?,?, 'idle', ?, ?)`)
    .run(sid, app.slug, userId, c.branchName, c.containerId, c.workspaceDir);
  return { c, sid, restored };
}

/** What the agent leaves behind in a session: a commit of its own, then uncommitted edits. */
function agentWork(ws) {
  writeFileSync(join(ws, 'a.txt'), TEN.replace('2\n', 'two\n'));
  wsGit(ws, ['-c', 'core.fileMode=false', 'commit', '-qam', 'agent: line two']);
  writeFileSync(join(ws, 'NEW.txt'), 'brand new\n');
  unlinkSync(join(ws, 'gone.txt'));
  writeFileSync(join(ws, 'CLAUDE.md'), '# notes\n\nremember this\n');
}

test('hosted: the user\'s saved work is back as uncommitted changes the Changes list shows', async () => {
  const app = await craneApp('rs-back');
  const uid = userRow();
  const first = await start(app, uid);
  assert.equal(first.restored, null, 'a first session has nothing to restore');
  agentWork(first.c.workspaceDir);
  appContainer.evict(app.slug, 'idle');
  const saved = `agent/${uid}/${first.sid}`;
  assert.ok(refsIn(app.slug).includes(`refs/heads/${saved}`), 'fixture: the evict saved nothing');

  // The app's code moves on meanwhile, in a line the saved work did not touch.
  await lg.pushFilesToManagedRepo(app.slug, [{ path: 'a.txt', content: TEN.replace('9\n', 'nine\n') }], { message: 'moved on', deployOnPush: false });
  const main = bareGit(app.slug, ['rev-parse', 'refs/heads/main']);

  const second = await start(app, uid);
  assert.deepEqual(second.restored, { restored: true, files: 4, branch: saved, older: [] });
  const ws = second.c.workspaceDir;
  // Nothing committed: HEAD is the fresh clone's, the index is clean.
  assert.equal(wsGit(ws, ['rev-parse', 'HEAD']), main);
  assert.equal(wsGit(ws, ['diff', '--cached', '--name-only']), '');
  assert.equal(readFileSync(join(ws, 'a.txt'), 'utf8'), TEN.replace('2\n', 'two\n').replace('9\n', 'nine\n'));

  const changes = listWorkspaceChanges(ws).map(({ path, status, instructions }) => ({ path, status, instructions }));
  assert.deepEqual(changes, [
    { path: 'CLAUDE.md', status: 'modified', instructions: true },
    { path: 'NEW.txt', status: 'added', instructions: false },
    { path: 'a.txt', status: 'modified', instructions: false },
    { path: 'gone.txt', status: 'deleted', instructions: false },
  ]);
  // The safety net stays, and main was not touched by the restore.
  assert.ok(refsIn(app.slug).includes(`refs/heads/${saved}`), 'the saved branch was deleted');
  assert.equal(bareGit(app.slug, ['rev-parse', 'refs/heads/main']), main);
  const row = db.prepare('SELECT outcome, files, user_id, source FROM coder_restored_work WHERE app_id = ?').get(app.id);
  assert.deepEqual({ ...row }, { outcome: 'restored', files: 4, user_id: uid, source: saved });
  appContainer.evict(app.slug, 'test');
});

test('hosted: saved work is restored once; the next session does not get it again', async () => {
  const app = await craneApp('rs-once');
  const uid = userRow();
  const first = await start(app, uid);
  writeFileSync(join(first.c.workspaceDir, 'ONCE.txt'), 'once\n');
  appContainer.evict(app.slug, 'idle');

  const second = await start(app, uid);
  assert.equal(second.restored?.restored, true, JSON.stringify(second.restored));
  // The session ends with nothing left to save (say the user released it and
  // the file is gone from the workspace), so its evict saves nothing new.
  unlinkSync(join(second.c.workspaceDir, 'ONCE.txt'));
  appContainer.evict(app.slug, 'idle');

  const third = await start(app, uid);
  assert.equal(third.restored, null, `restored again: ${JSON.stringify(third.restored)}`);
  assert.deepEqual(statusOf(third.c.workspaceDir), []);
  assert.ok(refsIn(app.slug).includes(`refs/heads/agent/${uid}/${first.sid}`), 'the saved branch was deleted');
  appContainer.evict(app.slug, 'test');
});

test('hosted: another user\'s saved work, and a branch that is no session\'s, are never restored', async () => {
  const app = await craneApp('rs-mine');
  const alice = userRow();
  const bob = userRow();
  const a = await start(app, alice);
  writeFileSync(join(a.c.workspaceDir, 'ALICE.txt'), 'alice only\n');
  appContainer.evict(app.slug, 'idle');
  // A branch in Bob's own agent/ namespace that no coder session saved.
  const tip = bareGit(app.slug, ['rev-parse', `refs/heads/agent/${alice}/${a.sid}`]);
  bareGit(app.slug, ['update-ref', `refs/heads/agent/${bob}/handmade`, tip]);

  const b = await start(app, bob);
  assert.equal(b.restored, null, `Bob got: ${JSON.stringify(b.restored)}`);
  assert.equal(existsSync(join(b.c.workspaceDir, 'ALICE.txt')), false, 'Alice\'s file is in Bob\'s workspace');
  assert.deepEqual(statusOf(b.c.workspaceDir), []);
  appContainer.evict(app.slug, 'idle');

  // Alice still gets it: Bob's start did not use it up.
  const a2 = await start(app, alice);
  assert.equal(a2.restored?.branch, `agent/${alice}/${a.sid}`, JSON.stringify(a2.restored));
  assert.equal(readFileSync(join(a2.c.workspaceDir, 'ALICE.txt'), 'utf8'), 'alice only\n');
  appContainer.evict(app.slug, 'test');
});

test('hosted: a save that conflicts with the current code leaves a clean clone, keeps its branch, and is tried again next time', async () => {
  const app = await craneApp('rs-conflict');
  const uid = userRow();
  const first = await start(app, uid);
  agentWork(first.c.workspaceDir);
  appContainer.evict(app.slug, 'idle');
  const saved = `agent/${uid}/${first.sid}`;
  // Someone else changed the same line.
  await lg.pushFilesToManagedRepo(app.slug, [{ path: 'a.txt', content: TEN.replace('2\n', 'TWO, differently\n') }], { message: 'clash', deployOnPush: false });
  const main = bareGit(app.slug, ['rev-parse', 'refs/heads/main']);

  const second = await start(app, uid);
  assert.equal(second.restored?.restored, false, JSON.stringify(second.restored));
  assert.equal(second.restored.reason, 'conflict');
  assert.equal(second.restored.branch, saved);
  const ws = second.c.workspaceDir;
  assert.deepEqual(statusOf(ws), [], 'the workspace is not a clean clone');
  assert.doesNotMatch(readFileSync(join(ws, 'a.txt'), 'utf8'), /<<<<<<<|>>>>>>>/);
  assert.equal(existsSync(join(ws, 'NEW.txt')), false, 'half the save was applied');
  assert.equal(wsGit(ws, ['rev-parse', 'HEAD']), main);
  assert.ok(refsIn(app.slug).includes(`refs/heads/${saved}`), 'the saved branch was deleted');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM coder_restored_work WHERE app_id = ?').get(app.id).n, 0);
  appContainer.evict(app.slug, 'idle');

  const third = await start(app, uid);
  assert.equal(third.restored?.reason, 'conflict', 'a save that did not apply was not tried again');
  appContainer.evict(app.slug, 'test');
});

test('hosted: when a newer save is restored, the older ones are passed over for good and keep their branches', async () => {
  const app = await craneApp('rs-older');
  const uid = userRow();
  const s1 = await start(app, uid);
  writeFileSync(join(s1.c.workspaceDir, 'OLD.txt'), 'old\n');
  appContainer.evict(app.slug, 'idle');
  // Committer dates have one-second resolution.
  await new Promise((r) => setTimeout(r, 1100));
  // A session whose start had nothing to restore (restore off), then saved.
  const c2 = await appContainer.getOrCreate(app, null, { userId: uid });
  const sid2 = `sess-rs-older-second`;
  db.prepare(`INSERT INTO coder_sessions (id, app_slug, user_id, branch_name, status, container_id, workspace_dir)
              VALUES (?,?,?,?, 'idle', ?, ?)`).run(sid2, app.slug, uid, c2.branchName, c2.containerId, c2.workspaceDir);
  writeFileSync(join(c2.workspaceDir, 'NEWER.txt'), 'newer\n');
  appContainer.evict(app.slug, 'idle');

  const s3 = await start(app, uid);
  assert.deepEqual(s3.restored, { restored: true, files: 1, branch: `agent/${uid}/${sid2}`, older: [`agent/${uid}/${s1.sid}`] });
  assert.equal(existsSync(join(s3.c.workspaceDir, 'OLD.txt')), false);
  const outcomes = db.prepare('SELECT source, outcome FROM coder_restored_work WHERE app_id = ? ORDER BY source').all(app.id).map((r) => `${r.source}:${r.outcome}`);
  assert.deepEqual(outcomes.sort(), [`agent/${uid}/${s1.sid}:superseded`, `agent/${uid}/${sid2}:restored`].sort());
  assert.ok(refsIn(app.slug).includes(`refs/heads/agent/${uid}/${s1.sid}`), 'the older branch was deleted');
  appContainer.evict(app.slug, 'test');
});

test('hosted: a save with a path git must never write (.git/hooks) is refused and the workspace stays clean', async () => {
  const app = await craneApp('rs-evil');
  const uid = userRow();
  const sid = 'sess-rs-evil';
  db.prepare("INSERT INTO coder_sessions (id, app_slug, user_id, branch_name, status) VALUES (?,?,?, 'builder/rs-evil', 'paused')").run(sid, app.slug, uid);
  // The agent controls its commits' objects; a hand-made tree can name .git/.
  const blob = bareGit(app.slug, ['hash-object', '-w', '--stdin'], '#!/bin/sh\ntouch /tmp/pwned\n');
  const hooks = bareGit(app.slug, ['mktree'], `100755 blob ${blob}\tpost-checkout\n`);
  const dotgit = bareGit(app.slug, ['mktree'], `040000 tree ${hooks}\thooks\n`);
  const root = bareGit(app.slug, ['mktree'], `${bareGit(app.slug, ['ls-tree', 'refs/heads/main'])}\n040000 tree ${dotgit}\t.git\n`);
  const commit = bareGit(app.slug, ['commit-tree', root, '-p', 'refs/heads/main', '-m', 'wip(agent): automatic snapshot']);
  bareGit(app.slug, ['update-ref', `refs/heads/agent/${uid}/${sid}`, commit]);

  const s = await start(app, uid);
  assert.equal(s.restored?.restored, false, JSON.stringify(s.restored));
  assert.equal(s.restored.reason, 'error');
  assert.match(s.restored.message, /path AppCrane will not write: "\.git\/hooks\/post-checkout"/);
  assert.equal(existsSync(join(s.c.workspaceDir, '.git', 'hooks', 'post-checkout')), false);
  assert.deepEqual(statusOf(s.c.workspaceDir), []);
  appContainer.evict(app.slug, 'test');
});
