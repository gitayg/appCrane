import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Restarting the server from the dashboard (services/serverReboot.js), over HTTP.
// The host's commands and files are faked: nothing here can restart a machine.
process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-reboot-'));
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { createGrant } = await import('../server/services/stepUp.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { default: routes, _setRebootDepsForTests } = await import('../server/routes/serverReboot.js');

const FILE = '/run/systemd/shutdown/scheduled';
let h;
beforeEach(() => {
  h = { calls: [], units: {}, sudo: true, files: { '/run/reboot-required': '', '/run/reboot-required.pkgs': 'libc6\n' } };
  db.prepare('DELETE FROM deployments').run();
  db.prepare('DELETE FROM audit_log').run();
  db.prepare('DELETE FROM step_up_grants').run();
  _setRebootDepsForTests({
    platform: 'linux', isRoot: false, exists: (p) => p in h.files,
    read: (p) => { if (p in h.files) return h.files[p]; throw new Error('ENOENT'); },
    run: async (bin, args) => {
      const c = [bin, ...args].join(' ');
      h.calls.push(c);
      if (c.startsWith('systemctl is-enabled')) return { ok: true, out: h.units[args[1]] || 'enabled', err: '' };
      if (bin === 'sudo' && !h.sudo) return { ok: false, out: '', err: 'a password is required' };
      if (c.startsWith('sudo -n shutdown -r')) h.files[FILE] = `USEC=${(Date.now() + 60000) * 1000}\nWARN_WALL=1\nMODE=reboot\n`;
      if (c === 'sudo -n shutdown -c') delete h.files[FILE];
      return { ok: true, out: '', err: '' };
    },
  });
});
const shutdowns = () => h.calls.filter((c) => c.includes('shutdown'));
const mk = (role) => {
  const key = generateApiKey('dhk_user');
  const id = db.prepare('INSERT INTO users (name,email,role,api_key_hash,active) VALUES (?,?,?,?,1)').run(role, `${role}@t.test`, role, hashApiKey(key)).lastInsertRowid;
  return { id, key };
};
const boss = mk('platform_admin');
const user = mk('user');
const app = db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES ('Orders','orders',901,'upload')").run().lastInsertRowid;

const web = express();
web.use('/api/server/reboot', routes);
web.use(errorHandler);
const srv = web.listen(0, '127.0.0.1');
await new Promise((r) => { srv.once('listening', r); });
after(() => { srv.close(); srv.closeAllConnections(); });
const call = async (who, method) => {
  const r = await fetch(`http://127.0.0.1:${srv.address().port}/api/server/reboot`, { method, headers: who ? { 'x-api-key': who.key } : {} });
  return { status: r.status, body: await r.json() };
};
const grant = () => createGrant(db, boss.id, 'restart_server');

test('only a platform admin sees or uses it', async () => {
  for (const who of [user, null]) for (const m of ['GET', 'POST', 'DELETE']) assert.ok([401, 403].includes((await call(who, m)).status));
  assert.deepEqual(h.calls, []);
});

test('a key alone cannot restart the server: a person confirms first', async () => {
  const r = await call(boss, 'POST');
  assert.equal(r.body.error.code, 'STEP_UP_REQUIRED');
  assert.deepEqual(shutdowns(), []);
});

test('it is scheduled a minute ahead, shown, cancelled, and both are in the audit log', async () => {
  const before = (await call(boss, 'GET')).body;
  assert.deepEqual([before.needed, before.scheduled_at, before.can_restart], [{ required: true, packages: ['libc6'] }, null, true]);
  grant();
  const r = await call(boss, 'POST');
  assert.equal(r.status, 200);
  assert.match(shutdowns()[0], /^sudo -n shutdown -r \+1 /);
  assert.ok(Math.abs(Date.parse(r.body.scheduled_at) - Date.now() - 60000) < 5000);
  assert.equal((await call(boss, 'POST')).body.error.code, 'REBOOT_SCHEDULED');
  assert.equal((await call(boss, 'DELETE')).body.scheduled_at, null);
  assert.equal((await call(boss, 'DELETE')).body.error.code, 'REBOOT_NOT_SCHEDULED');
  assert.deepEqual(db.prepare('SELECT action, user_id FROM audit_log ORDER BY id').all(), [
    { action: 'server-reboot-scheduled', user_id: boss.id }, { action: 'server-reboot-cancelled', user_id: boss.id }]);
});

test('it works when no update asks for it', async () => {
  h.files = {};
  grant();
  assert.equal((await call(boss, 'GET')).body.needed.required, false);
  assert.equal((await call(boss, 'POST')).status, 200);
});

test('refused, with the reason shown first: a service that would stay down, no root, a deployment, not Linux', async () => {
  grant();
  h.units.docker = 'disabled';
  assert.match((await call(boss, 'GET')).body.why_not, /docker\.service is not set to start/);
  assert.equal((await call(boss, 'POST')).body.error.code, 'REBOOT_UNAVAILABLE');
  h.units = {}; h.sudo = false;
  assert.match((await call(boss, 'GET')).body.why_not, /no root access/);
  assert.equal((await call(boss, 'POST')).status, 409);
  h.sudo = true;
  db.prepare("INSERT INTO deployments (app_id,env,version,status) VALUES (?,'sandbox','1','building')").run(app);
  assert.deepEqual((await call(boss, 'GET')).body.deploying, [{ app: 'Orders', env: 'sandbox' }]);
  assert.match((await call(boss, 'POST')).body.error.message, /Orders \(sandbox\) is being deployed/);
  assert.deepEqual(shutdowns(), []);
  _setRebootDepsForTests({ platform: 'darwin', run: async () => ({ ok: true, out: '', err: '' }) });
  assert.equal((await call(boss, 'GET')).body.can_restart, false);
});

test('a power-off scheduled on the server is not called a restart', async () => {
  h.files[FILE] = `USEC=${(Date.now() + 60000) * 1000}\nMODE=poweroff\n`;
  assert.equal((await call(boss, 'GET')).body.scheduled_at, null);
});
