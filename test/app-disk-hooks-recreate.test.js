import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { fileURLToPath, pathToFileURL } from 'url';
import { dirname, join } from 'path';
import { register } from 'node:module';

// Restart (containerRecreate.js) checks the env's disk image is mounted before
// it writes into shared/ or stops the running container: a refusal leaves the
// running container alone and issues no docker run. With the disk ready the
// argv is still the v2.145.0 golden one. appDisk is a recording fake (loader
// hook); the docker shim and app shapes are the parity test's.

const FAKE_DIR = mkdtempSync(join(tmpdir(), 'crane-diskhooks-rc-'));
const FAKE = join(FAKE_DIR, 'fake-app-disk.mjs');
writeFileSync(FAKE, `
const s = globalThis.__appDiskFake ??= { calls: [], impl: {} };
const rec = (name, args) => { s.calls.push({ name, args }); const f = s.impl[name]; return f ? f(...args) : undefined; };
export function getDiskLimits(...a) { return rec('getDiskLimits', a) ?? { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'fake' }; }
export async function diskState(...a) { return (await rec('diskState', a)) ?? { enforced: false, reason: 'fake', state: 'none', mounted: null, size_bytes: null, used_bytes: null, avail_bytes: null, layer_bytes: null, old_copy: null }; }
export async function assertDiskReadyForStart(...a) { await rec('assertDiskReadyForStart', a); }
export async function ensureDiskForFirstDeploy(...a) { await rec('ensureDiskForFirstDeploy', a); }
export async function beforeAppRename(...a) { await rec('beforeAppRename', a); }
export async function onAppRenamed(...a) { return (await rec('onAppRenamed', a)) ?? { renamed: [], failed: [] }; }
export async function onAppDeleted(...a) { await rec('onAppDeleted', a); }
export async function runDiskSweep(...a) { await rec('runDiskSweep', a); }
`);
const LOADER = join(FAKE_DIR, 'loader.mjs');
writeFileSync(LOADER, `
export async function resolve(specifier, context, next) {
  const r = await next(specifier, context);
  if (r.url.endsWith('/server/services/appDisk/index.js')) return { ...r, url: ${JSON.stringify(pathToFileURL(FAKE).href)}, shortCircuit: true };
  return r;
}
`);
register(pathToFileURL(LOADER).href);
const fake = globalThis.__appDiskFake ??= { calls: [], impl: {} };

const here = dirname(fileURLToPath(import.meta.url));
const GOLDEN = JSON.parse(readFileSync(join(here, 'fixtures', 'container-recreate-golden-argv.json'), 'utf8'));
const { prepare, SHAPES, sortEnv } = await import('./fixtures/container-recreate-golden.setup.js');
for (const g of Object.values(GOLDEN)) g.argv = g.argv.map(sortEnv);
const h = await prepare(join(here, '..', 'server'));
after(() => { h.close(); rmSync(FAKE_DIR, { recursive: true, force: true }); });

const { recreateEnvContainer } = await import('../server/services/containerRecreate.js');
const { AppError } = await import('../server/utils/errors.js');
const argvLog = () => readFileSync(h.LOG, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));

beforeEach(() => { fake.calls.length = 0; fake.impl = {}; });

const s = SHAPES[0];
const key = `${s.slug}/${s.env}`;
const appRow = () => h.db.prepare('SELECT * FROM apps WHERE slug = ?').get(s.slug);
const user = () => h.db.prepare("SELECT * FROM users WHERE email = 'o@t.test'").get();

test(`${key}: an env whose disk image will not mount is refused with the running container left alone`, async () => {
  fake.impl.assertDiskReadyForStart = () => { throw new AppError('The disk image of this env is not mounted', 409, 'DISK_NOT_MOUNTED'); };
  writeFileSync(h.LOG, '');
  await assert.rejects(recreateEnvContainer({ app: appRow(), env: s.env, actor: user(), reason: 'test' }), (e) => e.code === 'DISK_NOT_MOUNTED' && e.status === 409);
  const touched = argvLog().filter((a) => ['run', 'stop', 'rm', 'create', 'start'].includes(a[0]));
  assert.deepEqual(touched, [], 'a container was stopped or started');
  assert.deepEqual(fake.calls.map((c) => [c.name, c.args[0].id, c.args[1]]), [['assertDiskReadyForStart', appRow().id, s.env]]);
});

test(`${key}: the route answers 409 DISK_NOT_MOUNTED too`, async () => {
  fake.impl.assertDiskReadyForStart = () => { throw new AppError('The disk image of this env is not mounted', 409, 'DISK_NOT_MOUNTED'); };
  const r = await h.restart(s.slug, s.env);
  assert.equal(r.status, 409);
  assert.deepEqual(r.argv, []);
});

for (const shape of SHAPES) {
  test(`${shape.slug}/${shape.env}: with the disk ready the restart argv is unchanged from the golden one`, async () => {
    assert.deepEqual(await h.restart(shape.slug, shape.env), GOLDEN[`${shape.slug}/${shape.env}`]);
    assert.deepEqual(fake.calls.map((c) => c.name), ['assertDiskReadyForStart']);
  });
}
