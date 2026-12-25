import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync } from 'child_process';

// Container recovery with a real container and the real defaults: an app that
// exits 0 on SIGTERM (what a host shutdown sends) is not restarted by Docker
// under on-failure:2, and the sweep starts that same container again.

const IMAGE = 'busybox:latest';
const docker = (...a) => execFileSync('docker', a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 }).trim();
let skip = false;
try { docker('info'); try { docker('image', 'inspect', IMAGE); } catch { docker('pull', '-q', IMAGE); } } catch (e) { skip = `Docker or ${IMAGE} is not available`; }

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-recovery-live-'));
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', 'runc') ON CONFLICT(key) DO UPDATE SET value = 'runc'").run();

const slug = `recoverlive${process.pid}`;
const name = `appcrane-${slug}-production`;
after(() => { try { docker('rm', '-f', name); } catch { /* gone */ } });

test('an app that exited 0 is started again: same container, no new deployment', { skip }, async () => {
  const { getPortsForSlot } = await import('../server/services/portAllocator.js');
  const { runSweep, stopContainerRecovery } = await import('../server/services/containerRecovery.js');
  const slot = 700 + (process.pid % 200);
  const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug, slug, slot).lastInsertRowid);
  db.prepare("INSERT INTO deployments (app_id, env, status, commit_hash, started_at, finished_at) VALUES (?, 'production', 'live', 'abc1234', datetime('now','-1 hour'), datetime('now','-1 hour'))").run(appId);

  docker('run', '-d', '--name', name, '--label', 'appcrane=true', '--label', `slug=${slug}`, '--label', 'env=production',
    '--restart=on-failure:2', '--memory=512m', '-p', `127.0.0.1:${getPortsForSlot(slot).prod_be}:3000`, IMAGE,
    'sh', '-c', 'trap "exit 0" TERM; mkdir -p /w/api && echo ok > /w/api/health; httpd -f -p 3000 -h /w & while :; do sleep 0.2; done');
  const id = docker('inspect', '-f', '{{.Id}}', name);
  docker('kill', '--signal', 'TERM', name);
  for (let i = 0; i < 50 && docker('inspect', '-f', '{{.State.Status}}', name) !== 'exited'; i++) await new Promise(r => setTimeout(r, 100));
  assert.equal(docker('inspect', '-f', '{{.State.Status}}|{{.State.ExitCode}}', name), 'exited|0', 'Docker leaves a clean exit down');

  const out = await runSweep();
  stopContainerRecovery();
  assert.equal(out.results[0]?.outcome, 'recovered', JSON.stringify(out));
  assert.equal(out.results[0].detail.mode, 'start', JSON.stringify(out));
  assert.equal(docker('inspect', '-f', '{{.Id}}|{{.State.Status}}', name), `${id}|running`);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM deployments WHERE app_id = ?').get(appId).n, 1);
});
