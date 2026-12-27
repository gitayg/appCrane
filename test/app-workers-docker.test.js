import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'child_process';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Background workers in a real container whose tools are busybox's: started, its
// whole process tree ended on restart and pause, as a user that is not root.
const docker = (...a) => spawnSync('docker', a, { encoding: 'utf8', timeout: 60_000 });
const has = docker('info').status === 0;
process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-workers-live-')); process.env.ENCRYPTION_KEY = 'd'.repeat(64);
const slug = `wlive${process.pid}`; const name = `appcrane-${slug}-production`;
after(() => { if (has) docker('rm', '-f', name); });

test('a worker in a busybox container', { skip: !has && 'needs Docker', timeout: 110_000 }, async () => {
  const { initDb, getDb } = await import('../server/db.js'); initDb(); const db = getDb();
  const W = await import('../server/services/appWorkers.js');
  const up = docker('run', '-d', '--name', name, '--label', 'appcrane=true', '--network', 'none', '--cap-drop', 'ALL', '--user', '1000:1000', 'busybox:1.36', 'sleep', '600');
  assert.equal(up.status, 0, up.stderr);
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES ('W',?,1,'managed')").run(slug).lastInsertRowid);
  const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
  W.syncWorkers(db, id, 'production', [{ name: 'queue', command: 'echo "hi $APPCRANE_WORKER"; sleep 3333 & wait' }]);
  const until = async (fn) => { for (let i = 0; i < 100; i++) { if (await fn()) return true; await new Promise((r) => setTimeout(r, 200)); } return false; };
  // The shell and its child. busybox runs sleep without exec, so the child shows the shell's own arguments.
  const processes = () => docker('exec', name, 'ps', '-o', 'args').stdout.split('\n').filter((l) => l.includes('3333')).length;
  await W.tick();
  assert.ok(await until(() => W.listWorkers(db, app)[0].output?.includes('hi queue') && processes() === 2));
  const [w] = W.listWorkers(db, app); assert.equal(w.status, 'running');
  await W.restartWorker(db, app, w.id);
  assert.ok(await until(() => W.listWorkers(db, app)[0].running_since > w.running_since && processes() === 2), 'started again, and only that one is left');
  await W.pauseWorker(db, app, w.id, true);
  assert.ok(await until(() => processes() === 0), 'its children ended too');
  assert.equal(docker('inspect', '-f', '{{.State.Running}}', name).stdout.trim(), 'true', 'the app itself still runs');
});
