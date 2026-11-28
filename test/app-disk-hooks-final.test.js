import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, chmodSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { register } from 'node:module';
import { pathToFileURL } from 'url';

// The last round of the per-app disk image hooks: a deploy onto an unmounted
// image (shared/ root-owned and immutable underneath) is refused by the disk
// gate with the row marked failed, not by a mkdir before it; a rename whose
// move fails after the unmount mounts the images back; an image that was
// already lost is reported by the delete; the MCP delete audits only a delete
// that happened; a tenant purge does not count an unmounted env as purged; and
// a full mounted image names its own size. appDisk is a recording fake.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-diskfinal-'));
process.env.DATA_DIR = join(ROOT, 'data');
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
mkdirSync(process.env.DATA_DIR, { recursive: true });

const FAKE = join(ROOT, 'fake-app-disk.mjs');
writeFileSync(FAKE, `
const s = globalThis.__appDiskFake ??= { calls: [], impl: {} };
const rec = (name, args) => { s.calls.push({ name, args }); const f = s.impl[name]; return f ? f(...args) : undefined; };
export function getDiskLimits(...a) { return rec('getDiskLimits', a) ?? { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'fake' }; }
export async function diskState(...a) { return (await rec('diskState', a)) ?? { enforced: false, reason: 'fake', state: 'none', mounted: null, image_mb: null, fs_bytes: null, used_bytes: null, avail_bytes: null, layer_bytes: null, old_copy: null }; }
export async function assertDiskReadyForStart(...a) { await rec('assertDiskReadyForStart', a); }
export async function ensureDiskForFirstDeploy(...a) { await rec('ensureDiskForFirstDeploy', a); }
export async function beforeAppRename(...a) { await rec('beforeAppRename', a); }
export async function onAppRenamed(...a) { return (await rec('onAppRenamed', a)) ?? { renamed: [], failed: [] }; }
export async function onAppDeleted(...a) { return rec('onAppDeleted', a); }
export async function runDiskSweep(...a) { await rec('runDiskSweep', a); }
`);
const LOADER = join(ROOT, 'loader.mjs');
writeFileSync(LOADER, `
export async function resolve(specifier, context, next) {
  const r = await next(specifier, context);
  if (r.url.endsWith('/server/services/appDisk/index.js')) return { ...r, url: ${JSON.stringify(pathToFileURL(FAKE).href)}, shortCircuit: true };
  return r;
}
`);
register(pathToFileURL(LOADER).href);
const fake = globalThis.__appDiskFake ??= { calls: [], impl: {} };

// docker: no container exists (so a purge takes the host path); anything else fails.
const SHIM_DIR = join(ROOT, 'bin');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(join(SHIM_DIR, 'docker'), `#!/usr/bin/env node
if (process.argv[2] === 'inspect') process.stderr.write('Error: No such object\\n');
process.exit(1);
`, { mode: 0o755 });
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('memory_admission_mode', 'off')").run();
const { AppError } = await import('../server/utils/errors.js');
const { deployApp } = await import('../server/services/deployer.js');
const { renameApp } = await import('../server/services/appRename.js');
const { deleteApp } = await import('../server/services/appDelete.js');
const { deleteAppTool } = await import('../server/services/mcpGaps/deleteAppTool.js');
const { purgeTenant, purgeRevokedTenants } = await import('../server/services/tenants.js');
const { diskFullError } = await import('../server/services/appDataWrite.js');
const { createGrant } = await import('../server/services/stepUp.js');

const adminId = db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES ('A','a@t.test','platform_admin',1,'human')").run().lastInsertRowid;
const admin = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId);
const names = () => fake.calls.map((c) => c.name);
const UNMOUNTED = { enforced: false, reason: 'the disk image is not mounted', state: 'active', mounted: false, image_mb: 1024, fs_bytes: null, used_bytes: null, avail_bytes: null, layer_bytes: null, old_copy: null };
const shared = (slug, env) => join(process.env.DATA_DIR, 'apps', slug, env, 'shared');

beforeEach(() => { fake.calls.length = 0; fake.impl = {}; });

let slot = 60;
const imageApp = (slug) => {
  db.prepare("INSERT INTO apps (name, slug, slot, source_type, image_ref, container_port) VALUES (?, ?, ?, 'image', 'nginx:1', 80)").run(slug, slug, slot++);
  return db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
};
const managedApp = (slug, extra = {}) => {
  const id = db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch, multitenant) VALUES (?, ?, ?, 'managed', 'main', ?)").run(slug, slug, slot++, extra.multitenant ? 1 : 0).lastInsertRowid;
  const dataDir = join(shared(slug, 'production'), 'data');
  mkdirSync(dataDir, { recursive: true });
  writeFileSync(join(dataDir, 'keep.txt'), 'x');
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
};

test('deploy onto an unmounted image (shared/ not writable underneath): refused by the disk gate, row failed with the reason, nothing created in shared/', async () => {
  const app = imageApp('fin-d2');
  fake.impl.assertDiskReadyForStart = () => { throw new AppError('The disk image of fin-d2 sandbox is not mounted', 409, 'DISK_NOT_MOUNTED'); };
  mkdirSync(shared('fin-d2', 'sandbox'), { recursive: true });
  chmodSync(shared('fin-d2', 'sandbox'), 0o000);
  const id = db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'pending')").run(app.id).lastInsertRowid;
  let err = null;
  try { await deployApp(id, app, 'sandbox', { sand_be: 1, prod_be: 2 }); } catch (e) { err = e; }
  chmodSync(shared('fin-d2', 'sandbox'), 0o755);
  assert.equal(err?.code, 'DISK_NOT_MOUNTED', `refused by ${err?.code}: ${err?.message}`);
  assert.deepEqual(names(), ['ensureDiskForFirstDeploy', 'assertDiskReadyForStart']);
  const row = db.prepare('SELECT status, failure_reason FROM deployments WHERE id = ?').get(id);
  assert.equal(row.status, 'failed');
  assert.match(row.failure_reason, /not mounted/);
  assert.equal(existsSync(join(shared('fin-d2', 'sandbox'), 'data')), false);
});

test('deploy: shared/data is created only after the first-deploy image and the mount check', async () => {
  const app = imageApp('fin-order');
  const seen = {};
  fake.impl.ensureDiskForFirstDeploy = () => { seen.atConvert = existsSync(join(shared('fin-order', 'sandbox'), 'data')); };
  fake.impl.assertDiskReadyForStart = () => { seen.atGate ??= existsSync(join(shared('fin-order', 'sandbox'), 'data')); };
  const id = db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'pending')").run(app.id).lastInsertRowid;
  await deployApp(id, app, 'sandbox', { sand_be: 1, prod_be: 2 }).catch(() => {});
  assert.deepEqual(seen, { atConvert: false, atGate: false });
  assert.equal(existsSync(join(shared('fin-order', 'sandbox'), 'data')), true, 'the deploy went on to create /data after the gate');
});

test('rename: a move that fails after the images were unmounted mounts them back at the old slug', async () => {
  const app = managedApp('fin-rn');
  fake.impl.beforeAppRename = () => {
    // Something now occupies the new path, so the directory move fails.
    mkdirSync(join(process.env.DATA_DIR, 'apps', 'fin-rn2', 'x'), { recursive: true });
  };
  await assert.rejects(renameApp({ app, newSlug: 'fin-rn2', user: admin }), (e) => e.code === 'RENAME_FAILED');
  assert.equal(db.prepare('SELECT slug FROM apps WHERE id = ?').get(app.id).slug, 'fin-rn');
  const remounts = fake.calls.filter((c) => c.name === 'assertDiskReadyForStart').map((c) => [c.args[0].id, c.args[0].slug, c.args[1]]);
  assert.deepEqual(remounts, [[app.id, 'fin-rn', 'production'], [app.id, 'fin-rn', 'sandbox']]);
  assert.ok(names().indexOf('beforeAppRename') < names().indexOf('assertDiskReadyForStart'));
  assert.equal(names().includes('onAppRenamed'), false);
});

test('delete: an env whose image was already lost is reported as disk_lost, and the delete goes ahead', async () => {
  const app = managedApp('fin-lost');
  fake.impl.onAppDeleted = () => ({ lost: ['sandbox'] });
  const r = await deleteApp(app);
  assert.deepEqual(r.disk_lost, ['sandbox']);
  assert.equal(db.prepare('SELECT 1 FROM apps WHERE id = ?').get(app.id), undefined);
});

test('delete: no disk_lost key when no image was lost', async () => {
  const app = managedApp('fin-nolost');
  const r = await deleteApp(app);
  assert.equal('disk_lost' in r, false);
});

test('MCP delete refused by the disk: the message starts with the code, audited as app-delete-refused, no app-delete row', async () => {
  const app = managedApp('fin-mcp-r');
  createGrant(db, admin.id, 'delete_app', app.id);
  fake.impl.onAppDeleted = () => { throw new AppError('fin-mcp-r production: copying the data off the image failed', 409, 'DISK_RELEASE_FAILED'); };
  await assert.rejects(deleteAppTool.handler(admin, { slug: 'fin-mcp-r', confirm_slug: 'fin-mcp-r' }), (e) => /^DISK_RELEASE_FAILED: The app was not deleted/.test(e.message));
  assert.ok(db.prepare('SELECT 1 FROM apps WHERE id = ?').get(app.id));
  const rows = db.prepare("SELECT action, detail FROM audit_log WHERE action LIKE 'app-delete%' AND detail LIKE '%fin-mcp-r%'").all();
  assert.deepEqual(rows.map((r) => r.action), ['app-delete-refused']);
  const d = JSON.parse(rows[0].detail);
  assert.equal(d.code, 'DISK_RELEASE_FAILED');
  assert.equal(d.slug, 'fin-mcp-r');
});

test('MCP delete that succeeds is audited after it, with disk_lost passed through', async () => {
  const app = managedApp('fin-mcp-ok');
  createGrant(db, admin.id, 'delete_app', app.id);
  const seen = {};
  fake.impl.onAppDeleted = () => {
    seen.auditedBefore = !!db.prepare("SELECT 1 FROM audit_log WHERE action = 'app-delete' AND detail LIKE '%fin-mcp-ok%'").get();
    return { lost: ['production'] };
  };
  const out = await deleteAppTool.handler(admin, { slug: 'fin-mcp-ok', confirm_slug: 'fin-mcp-ok' });
  assert.equal(out.deleted, true);
  assert.deepEqual(out.disk_lost, ['production']);
  assert.equal(seen.auditedBefore, false, 'app-delete was written before the delete ran');
  const row = db.prepare("SELECT detail FROM audit_log WHERE action = 'app-delete' AND detail LIKE '%fin-mcp-ok%'").get();
  assert.deepEqual(JSON.parse(row.detail), { via: 'mcp', slug: 'fin-mcp-ok', disk_lost: ['production'] });
});

test('tenant purge: an env whose image is not mounted is not purged and not counted; the other env is; 409 DISK_NOT_MOUNTED', async () => {
  const app = managedApp('fin-tn', { multitenant: true });
  const tenantFile = (env) => join(shared('fin-tn', env), 'data', 'tenants', 'acme.test', 'u7', 'db.sqlite');
  for (const env of ['production', 'sandbox']) {
    mkdirSync(join(tenantFile(env), '..'), { recursive: true });
    writeFileSync(tenantFile(env), 'T');
  }
  fake.impl.diskState = (a, env) => (env === 'production' ? UNMOUNTED : undefined);
  await assert.rejects(purgeTenant('fin-tn', 'dana@acme.test', 7, app), (e) => e.status === 409 && e.code === 'DISK_NOT_MOUNTED' && /production/.test(e.message) && !/sandbox/.test(e.message));
  assert.equal(existsSync(tenantFile('production')), true, 'the empty directory under the image was purged as if it were the data');
  assert.equal(existsSync(tenantFile('sandbox')), false);
});

test('tenant purge on revoke passes the app row, so the mount is checked there too, and never throws into the caller', async () => {
  const app = managedApp('fin-tn2', { multitenant: true });
  const file = join(shared('fin-tn2', 'production'), 'data', 'tenants', 'acme.test', 'u8', 'db.sqlite');
  mkdirSync(join(file, '..'), { recursive: true });
  writeFileSync(file, 'T');
  fake.impl.diskState = (a, env) => (env === 'production' ? UNMOUNTED : undefined);
  await purgeRevokedTenants(db, 8, 'dana@acme.test', [app.id]);
  assert.equal(existsSync(file), true);
  assert.ok(fake.calls.some((c) => c.name === 'diskState' && c.args[0].id === app.id && c.args[1] === 'production'));
});

test('ENOSPC on a mounted image names the image size as the hard limit, even when enforced is not reported', async () => {
  managedApp('fin-full');
  fake.impl.diskState = () => ({ ...UNMOUNTED, mounted: true, reason: 'the disk image cannot be checked' });
  const e = await diskFullError({ slug: 'fin-full', env: 'production' });
  assert.equal(e.code, 'DISK_FULL');
  assert.match(e.message, /reached its hard limit of 1024 MB/);
});

test('the not-mounted refusal no longer promises that a deploy mounts the image', () => {
  const src = readFileSync(new URL('../server/services/appDataWrite.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /A Restart or a deploy mounts it again\./);
  assert.match(src, /tries to mount it again, and does not start the app while it cannot/);
});
