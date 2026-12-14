import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import http from 'node:http';

// An OS-package layer (autoPatch/packageLayerStore.js) through the real
// deployer: which image `docker run` starts on a plain redeploy, a redeploy
// after the tag moved, a rollback, a promote, a named layer on the wrong base,
// and a layer whose image is gone from the host. Same recording docker shim
// and real health servers as test/image-deploy.test.js.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-pkg-layer-deploy-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const SHIM_DIR = join(process.env.DATA_DIR, 'bin');
const ARGV_LOG = join(process.env.DATA_DIR, 'docker-argv.log');
const RULES = join(process.env.DATA_DIR, 'docker-rules.json');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n' +
  'const { appendFileSync, readFileSync, existsSync } = require("fs");\n' +
  'const argv = process.argv.slice(2);\n' +
  'appendFileSync(process.env.CRANE_TEST_DOCKER_LOG, argv.map(a => a + "\\n").join("") + "\\0");\n' +
  'const rf = process.env.CRANE_TEST_DOCKER_RULES;\n' +
  'const rules = rf && existsSync(rf) ? JSON.parse(readFileSync(rf, "utf8")) : [];\n' +
  'for (const r of rules) {\n' +
  '  if (r.match.every(tok => argv.includes(tok))) { process.stdout.write(r.stdout || ""); process.exit(r.code || 0); }\n' +
  '}\n' +
  'process.stdout.write("0123456789abcdef\\n");\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_LOG = ARGV_LOG;
process.env.CRANE_TEST_DOCKER_RULES = RULES;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const DIGEST_A = `sha256:${'a1'.repeat(32)}`;
const DIGEST_B = `sha256:${'b2'.repeat(32)}`;
const REPO = 'lscr.test/bookstack';
let currentDigest = DIGEST_A;
function setRules() {
  writeFileSync(RULES, JSON.stringify([
    { match: ['image', 'inspect', `${REPO}@${DIGEST_A}`], stdout: `${REPO}@${DIGEST_A}\n` },
    { match: ['image', 'inspect', `${REPO}@${DIGEST_B}`], stdout: `${REPO}@${DIGEST_B}\n` },
    { match: ['image', 'inspect'], stdout: `${REPO}@${currentDigest}\n` },
    { match: ['network', 'inspect'], stdout: 'false|172.20.0.0/16\n' },
    { match: ['images', '--filter'], stdout: '' },
  ]));
}
setRules();

const dockerCalls = () => (existsSync(ARGV_LOG) ? readFileSync(ARGV_LOG, 'utf8').split('\0').filter((r) => r.trim()).map((r) => r.split('\n').filter(Boolean)) : []);
const clearDockerCalls = () => { if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG); };
function runImage() {
  const runs = dockerCalls().filter((c) => c[0] === 'run' && !c.includes('appcrane-roothelper=true'));
  assert.equal(runs.length, 1, `expected one docker run, saw ${runs.length}`);
  const args = runs[0];
  let i = 0;
  while (i < args.length) {
    const tok = args[i];
    if (tok === 'run' || tok === '-d') { i += 1; continue; }
    if (tok.startsWith('-')) { i += tok.includes('=') ? 1 : 2; continue; }
    return tok;
  }
  return null;
}

const logger = (await import('../server/utils/logger.js')).default;
for (const lvl of ['warn', 'info', 'debug']) logger[lvl] = () => {};

const { initDb, getDb } = await import('../server/db.js');
initDb();
getDb().prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();
const db = getDb();
const { deployApp, rollbackApp, promoteApp } = await import('../server/services/deployer.js');
const { getPortsForSlot } = await import('../server/services/portAllocator.js');
const store = await import('../server/services/autoPatch/packageLayerStore.js');

const LAYER_REF = 'appcrane-pkglayer-layered:0123456789abcdef';
const LAYER_ID = 'sha256:' + 'c3'.repeat(32);
let present = new Map([[LAYER_REF, LAYER_ID]]);
const builds = [];
let buildFails = null;
store._setLayerStoreDepsForTests({
  imageId: async (ref) => present.get(ref) || null,
  build: async (a) => {
    builds.push(a);
    if (buildFails) throw new Error(buildFails);
    present.set(LAYER_REF, LAYER_ID);
    return { layerRef: LAYER_REF, imageId: LAYER_ID, versions: { nginx: '1.30.9-r0' } };
  },
});

const healthServers = [];
function startHealthServer(port) {
  return new Promise((res) => {
    const s = http.createServer((req, out) => { out.writeHead(200, { 'content-type': 'application/json' }); out.end('{"status":"ok"}'); });
    s.on('error', () => res(null));
    s.listen(port, '127.0.0.1', () => res(s));
  });
}
let SLOT = null;
let PORTS = null;
for (let slot = 12645; slot < 12745 && SLOT === null; slot++) {
  const ports = getPortsForSlot(slot);
  const sand = await startHealthServer(ports.sand_be);
  if (!sand) continue;
  const prod = await startHealthServer(ports.prod_be);
  if (!prod) { sand.close(); continue; }
  SLOT = slot; PORTS = ports; healthServers.push(sand, prod);
}
assert.ok(SLOT !== null, 'no free slot');

let userId;
let app;
let layer;
before(() => {
  userId = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('U','pl@x.io','platform_admin','unused',1,'human')").run().lastInsertRowid;
  db.prepare("INSERT INTO apps (name,slug,slot,source_type,image_ref,container_port,health_path) VALUES ('Layered','layered',?,'image',?,8080,'/')").run(SLOT, `${REPO}:26.12`);
  app = db.prepare("SELECT * FROM apps WHERE slug = 'layered'").get();
  layer = store.recordCandidate(db, {
    appId: app.id, runId: null, baseRef: `${REPO}@${DIGEST_A}`, distro: 'alpine',
    packages: [{ name: 'nginx', installed: '1.30.8-r2', fixed: '1.30.9-r0', ids: ['CVE-2026-1'] }], layerKey: '0123456789abcdef',
  });
  store.recordBuilt(db, layer.id, { layerRef: LAYER_REF, imageId: LAYER_ID, versions: {} });
});
after(() => { for (const s of healthServers) { s.closeAllConnections?.(); s.unref(); s.close(); } });

const rowFor = (id) => db.prepare('SELECT * FROM deployments WHERE id = ?').get(id);
async function deploy(env = 'sandbox', opts = {}, { fails = false } = {}) {
  clearDockerCalls();
  const id = db.prepare("INSERT INTO deployments (app_id, env, status, deployed_by) VALUES (?, ?, 'pending', ?)").run(app.id, env, userId).lastInsertRowid;
  if (fails) await assert.rejects(() => deployApp(id, app, env, PORTS, opts));
  else await deployApp(id, app, env, PORTS, opts);
  return id;
}
async function waitLive(id) {
  const deadline = Date.now() + 20000;
  let r;
  do { r = rowFor(id); if (['live', 'failed'].includes(r.status)) return r; await new Promise((res) => setTimeout(res, 25)); } while (Date.now() < deadline);
  return r;
}

test('a candidate layer is not applied by a plain deploy: only a run that names it gets it', async () => {
  const id = await deploy();
  assert.equal(rowFor(id).status, 'live', rowFor(id).log);
  assert.equal(runImage(), `${REPO}@${DIGEST_A}`);
  assert.equal(rowFor(id).package_layer_id, null);
});

test('a deploy that names the layer starts the layer image; image_ref keeps the registry digest', async () => {
  const id = await deploy('sandbox', { imageRef: `${REPO}@${DIGEST_A}`, packageLayerId: layer.id });
  const row = rowFor(id);
  assert.equal(row.status, 'live', row.log);
  assert.equal(runImage(), LAYER_REF);
  assert.equal(row.image_ref, `${REPO}@${DIGEST_A}`);
  assert.equal(row.package_layer_id, layer.id);
});

test('active layer: a plain redeploy of the same digest keeps it', async () => {
  store.activate(db, layer.id);
  const id = await deploy();
  assert.equal(rowFor(id).status, 'live', rowFor(id).log);
  assert.equal(runImage(), LAYER_REF, 'the plain redeploy must not drop the upgrades');
  assert.equal(rowFor(id).package_layer_id, layer.id);
});

test('the scanner scans the layer image a layered deployment runs, not the bare base', async () => {
  const { scanTargetFor } = await import('../server/services/imageScan.js');
  assert.equal(scanTargetFor(db, app, 'sandbox').ref, LAYER_REF);
});

test('promote ships the layer sandbox ran', async () => {
  db.prepare("UPDATE deployments SET started_at = datetime('now','-1 hour') WHERE app_id = ? AND env = 'sandbox' AND package_layer_id IS NULL").run(app.id);
  clearDockerCalls();
  // Not active for this call, so only the layer the sandbox row names can put it in production.
  db.prepare("UPDATE image_package_layers SET status = 'candidate' WHERE id = ?").run(layer.id);
  const res = await promoteApp(app, userId);
  const prod = await waitLive(res.deployment_id);
  store.activate(db, layer.id);
  assert.equal(prod.status, 'live', prod.log);
  assert.equal(prod.package_layer_id, layer.id);
  assert.equal(runImage(), LAYER_REF);
});

test('the tag moved: a plain redeploy resolves the new digest and never applies the layer to it', async () => {
  currentDigest = DIGEST_B; setRules();
  const id = await deploy();
  const row = rowFor(id);
  assert.equal(row.status, 'live', row.log);
  assert.equal(runImage(), `${REPO}@${DIGEST_B}`);
  assert.equal(row.package_layer_id, null);
});

test('rollback to the layered deployment starts the layer again', async () => {
  const target = db.prepare("SELECT id FROM deployments WHERE app_id = ? AND env = 'sandbox' AND package_layer_id = ? ORDER BY id DESC LIMIT 1").get(app.id, layer.id);
  clearDockerCalls();
  db.prepare("UPDATE image_package_layers SET status = 'candidate' WHERE id = ?").run(layer.id);
  const res = await rollbackApp(app, 'sandbox', target.id, userId);
  store.activate(db, layer.id);
  const row = rowFor(res.deployment_id);
  assert.equal(row.status, 'live', row.log);
  assert.equal(row.package_layer_id, layer.id);
  assert.equal(runImage(), LAYER_REF);
  currentDigest = DIGEST_A; setRules();
});

test('a named layer on another base is refused, not applied', async () => {
  const id = await deploy('sandbox', { imageRef: `${REPO}@${DIGEST_B}`, packageLayerId: layer.id }, { fails: true });
  const row = rowFor(id);
  assert.equal(row.status, 'failed');
  assert.match(row.log, /never applied to another base/);
  assert.equal(dockerCalls().filter((c) => c[0] === 'run' && !c.includes('appcrane-roothelper=true')).length, 0);
});

test('the layer image is gone from the host: rebuilt from the recorded packages, then started', async () => {
  present = new Map();
  builds.length = 0;
  const id = await deploy();
  const row = rowFor(id);
  assert.equal(row.status, 'live', row.log);
  assert.equal(builds.length, 1);
  assert.equal(builds[0].baseRef, `${REPO}@${DIGEST_A}`);
  assert.deepEqual(builds[0].packages.map((p) => [p.name, p.fixed]), [['nginx', '1.30.9-r0']]);
  assert.equal(runImage(), LAYER_REF);
});

test('the layer cannot be rebuilt: the deploy fails rather than start the base without it', async () => {
  present = new Map();
  buildFails = 'mirror unreachable';
  const id = await deploy('sandbox', {}, { fails: true });
  const row = rowFor(id);
  buildFails = null;
  present = new Map([[LAYER_REF, LAYER_ID]]);
  assert.equal(row.status, 'failed');
  assert.match(row.log, /could not be rebuilt on this host \(mirror unreachable\)/);
});
