import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Managed MongoDB under APPCRANE_FIPS (server/services/fipsMongo.js): Community
// refused under require for a new database or server, with a message that says
// what to do; the Enterprise set-up (pinned, measured image + licence
// acknowledgement); the Enterprise start command; and the REST and MCP
// refusals as a caller sees them. No Docker: the refusal comes before any.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-fips-mongo-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.APPCRANE_FIPS;

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
initDb();
const db = getDb();

const fm = await import('../server/services/fipsMongo.js');
const mongo = await import('../server/services/managedMongo.js');
const mdb = await import('../server/services/managedDb.js');
const { ownedSettingRoute, guardedSettingKey } = await import('../server/services/settingsOwnedKeys.js');
const { callTool } = await import('../server/services/mcpTools.js');
const routes = await import('../server/routes/managedDb.js');

after(() => { try { rmSync(process.env.DATA_DIR, { recursive: true, force: true }); } catch (_) {} });

const IMAGE = 'mongodb/mongodb-enterprise-server:8.0.38-ubi9';
const ADMIN = { id: Number(db.prepare("INSERT INTO users (name, email, role, active, kind) VALUES ('Ada', 'ada@example.invalid', 'platform_admin', 1, 'human')").run().lastInsertRowid), email: 'ada@example.invalid' };

function clear() {
  db.prepare("DELETE FROM settings WHERE key LIKE 'mongo_enterprise_%'").run();
  db.prepare("DELETE FROM managed_db_servers WHERE engine = 'mongo'").run();
  fm._resetWarningsForTests();
}
function setUp({ licence = true } = {}) {
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('mongo_enterprise_image', ?)").run(IMAGE);
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('mongo_enterprise_verified', ?)").run(JSON.stringify({ image: IMAGE, version: '8.0.38' }));
  if (licence) {
    db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('mongo_enterprise_licence', ?)")
      .run(JSON.stringify({ statement_version: fm.LICENCE_STATEMENT_VERSION, user_id: ADMIN.id, by: ADMIN.email, at: '2026-11-29T00:00:00Z', reference: null }));
  }
}
function communityServer() {
  db.prepare("INSERT INTO managed_db_servers (engine, container_name, image, host_port, admin_password_enc) VALUES ('mongo', 'x', 'mongo:8.0', 47017, 'e')").run();
}
const env = (mode) => ({ APPCRANE_FIPS: mode });

beforeEach(clear);

// ── The plan ────────────────────────────────────────────────────────────────

test('APPCRANE_FIPS=off: Community, as before, nothing refused', () => {
  const p = fm.mongoPlan(db, env('off'));
  assert.equal(p.edition, 'community');
  assert.equal(p.image, mongo.MONGO_IMAGE);
  assert.equal(p.refusal, null);
  assert.equal(p.warning, null);
});

test('require with nothing set up: a new database is refused with FIPS_MONGO_COMMUNITY, saying why and what to do', () => {
  let err;
  try { fm.assertNewMongoDatabase('create a managed MongoDB database', db, env('require')); } catch (e) { err = e; }
  assert.ok(err, 'must throw');
  assert.equal(err.code, 'FIPS_MONGO_COMMUNITY');
  assert.equal(err.status, 409);
  assert.match(err.message, /FIPS mode is only available with MongoDB Enterprise edition/);
  assert.match(err.message, /Settings > Security > MongoDB under FIPS/);
  assert.match(err.message, /no product key/);
  assert.match(err.message, /APPCRANE_FIPS=prefer/);
  assert.deepEqual(err.publicDetails.fips_mongo.missing, ['image', 'licence']);
  assert.equal(err.publicDetails.fips_mongo.settings_path, fm.SETTINGS_PATH);
});

test('prefer with nothing set up: Community with a warning, not a refusal', () => {
  const p = fm.assertNewMongoDatabase('x', db, env('prefer'));
  assert.equal(p.edition, 'community');
  assert.match(p.warning, /FIPS mode is only available with MongoDB Enterprise/);
});

test('require, image verified but no licence confirmation: still refused, naming the licence', () => {
  setUp({ licence: false });
  const p = fm.mongoPlan(db, env('require'));
  assert.deepEqual(p.missing, ['licence']);
  assert.match(p.refusal, /nobody has confirmed the MongoDB subscription/);
});

test('require, an image that was never verified (verified record is for another image): refused', () => {
  setUp();
  db.prepare("UPDATE settings SET value = 'mongodb/mongodb-enterprise-server:8.0.39-ubi9' WHERE key = 'mongo_enterprise_image'").run();
  assert.deepEqual(fm.mongoPlan(db, env('require')).missing, ['verification']);
});

test('require, set up, no server yet: the new server is Enterprise in FIPS mode on the pinned image', () => {
  setUp();
  const p = fm.assertNewMongoDatabase('x', db, env('require'));
  assert.equal(p.edition, 'enterprise-fips');
  assert.equal(p.image, IMAGE);
  assert.equal(p.fips, true);
});

test('require, set up, but the existing server holds Community data: a new database is refused until it is converted', () => {
  setUp();
  communityServer();
  assert.throws(() => fm.assertNewMongoDatabase('x', db, env('require')), (e) => {
    assert.equal(e.code, 'FIPS_MONGO_COMMUNITY');
    assert.deepEqual(e.publicDetails.fips_mongo.missing, ['convert']);
    assert.match(e.message, /Convert to Enterprise/);
    return true;
  });
  const s = fm.mongoFipsStatus(db, env('require'));
  assert.equal(s.server_edition, 'community');
  assert.equal(s.ok, false);
});

test('a converted (Enterprise) server stays Enterprise, also with FIPS off', () => {
  setUp();
  communityServer();
  fm.recordServerEdition('enterprise-fips', IMAGE, ADMIN, db);
  for (const m of ['off', 'prefer', 'require']) {
    const p = fm.mongoPlan(db, env(m));
    assert.equal(p.edition, 'enterprise-fips', m);
    assert.equal(p.refusal, null, m);
  }
  assert.equal(fm.mongoFipsStatus(db, env('require')).ok, true);
});

// ── The setting ─────────────────────────────────────────────────────────────

test('the image must be pinned: a moving tag is refused, a full version or a digest is accepted', () => {
  for (const bad of ['mongodb/mongodb-enterprise-server:8.0-ubi9', 'mongodb/mongodb-enterprise-server', 'mongodb/mongodb-enterprise-server:latest', 'a b']) {
    assert.throws(() => fm.assertPinnedImage(bad), { code: 'VALIDATION' }, bad);
  }
  assert.equal(fm.assertPinnedImage(IMAGE), IMAGE);
  assert.equal(fm.assertPinnedImage(`mongodb/mongodb-enterprise-server@sha256:${'a'.repeat(64)}`).includes('@sha256:'), true);
});

const BUILD = (modules, version = '8.0.38', ssl = 'OpenSSL 3.5.9 29 Sep 2026') => `db version v${version}\nBuild Info: ${JSON.stringify({ version, openSSLVersion: ssl, modules }, null, 4)}\n`;
function fakeRun({ modules = ['enterprise'], version = '8.0.38', fipsOut = '{"msg":"FIPS 140 mode activated"}', fipsCode = 0, layout = 0 } = {}) {
  const calls = [];
  const run = async (args) => {
    calls.push(args);
    if (args[0] === 'image') return { code: 0, out: 'sha256:abc\n' };
    if (args.includes('--version')) return { code: 0, out: BUILD(modules, version) };
    if (args.includes('--user')) return { code: layout, out: '' };
    return { code: fipsCode, out: fipsOut };
  };
  return { run, calls };
}

test('verifying an image: Community, the wrong series, an image without a FIPS provider and the wrong layout are each refused by name', async () => {
  await assert.rejects(fm.verifyEnterpriseImage('mongo:8.0.30', { run: fakeRun({ modules: [] }).run }), { code: 'FIPS_MONGO_NOT_ENTERPRISE' });
  await assert.rejects(fm.verifyEnterpriseImage(IMAGE, { run: fakeRun({ version: '8.2.1' }).run }), { code: 'FIPS_MONGO_WRONG_SERIES' });
  // Verbatim from mongodb-enterprise-server:8.0-ubuntu2204 (measured).
  const ubuntu = '{"s":"F","c":"NETWORK","id":7585801,"ctx":"main","msg":"Failed to load OpenSSL 3 FIPS provider. OpenSSL was not compiled with FIPS support.","attr":{"error":"error:12800067:DSO support routines::could not load the shared library"}}';
  await assert.rejects(fm.verifyEnterpriseImage('mongodb/mongodb-enterprise-server:8.0.38-ubuntu2204', { run: fakeRun({ fipsOut: ubuntu, fipsCode: 14 }).run }), (e) => {
    assert.equal(e.code, 'FIPS_MONGO_NO_PROVIDER');
    assert.match(e.message, /Failed to load OpenSSL 3 FIPS provider/);
    return true;
  });
  await assert.rejects(fm.verifyEnterpriseImage(IMAGE, { run: fakeRun({ layout: 1 }).run }), { code: 'FIPS_MONGO_IMAGE_LAYOUT' });
  const ok = await fm.verifyEnterpriseImage(IMAGE, { run: fakeRun().run });
  assert.equal(ok.image, IMAGE);
  assert.equal(ok.version, '8.0.38');
  assert.equal(ok.openssl, 'OpenSSL 3.5.9 29 Sep 2026');
});

test('the licence acknowledgement records who, when and the reference, is audited, and can be withdrawn', async () => {
  const verify = async (image) => ({ image, version: '8.0.38', openssl: 'x', checked_at: 'now' });
  const v = await fm.updateEnterpriseSetting({ image: IMAGE, acknowledge: true, reference: 'EA-2026-0042' }, ADMIN, { db, verify });
  assert.equal(v.ready, true);
  assert.equal(v.licence.by, 'ada@example.invalid');
  assert.equal(v.licence.user_id, ADMIN.id);
  assert.equal(v.licence.reference, 'EA-2026-0042');
  assert.ok(Date.parse(v.licence.at));
  const audit = db.prepare("SELECT detail FROM audit_log WHERE action = 'mongo-enterprise-setting' ORDER BY id DESC").get();
  assert.match(audit.detail, /EA-2026-0042/);
  const w = await fm.updateEnterpriseSetting({ withdraw: true }, ADMIN, { db, verify });
  assert.equal(w.ready, false);
  assert.deepEqual(w.missing, ['licence']);
  await assert.rejects(fm.updateEnterpriseSetting({ reference: 'x'.repeat(201) }, ADMIN, { db, verify }), { code: 'VALIDATION' });
  await assert.rejects(fm.updateEnterpriseSetting({ reference: 'a\nb', acknowledge: true }, ADMIN, { db, verify }), { code: 'VALIDATION' });
  await assert.rejects(fm.updateEnterpriseSetting({}, ADMIN, { db, verify }), { code: 'VALIDATION' });
});

test('a failed verification stores nothing', async () => {
  await assert.rejects(fm.updateEnterpriseSetting({ image: IMAGE }, ADMIN, { db, verify: async () => { throw Object.assign(new Error('no'), { code: 'FIPS_MONGO_NO_PROVIDER' }); } }));
  assert.equal(fm.enterpriseConfig(db).image, null);
});

test('the generic settings writer and a settings import cannot write the mongo_enterprise_ keys', () => {
  for (const k of [fm.IMAGE_KEY, fm.VERIFIED_KEY, fm.LICENCE_KEY, fm.SERVER_KEY]) {
    assert.equal(ownedSettingRoute(k), fm.SETTING_ROUTE, k);
    assert.ok(guardedSettingKey(k), k);
  }
});

// ── The Enterprise start command ────────────────────────────────────────────

test('the Enterprise start command: root to set up, setpriv to mongod, the python entrypoint, --tlsFIPSMode; Community unchanged', () => {
  const ent = mongo.serverCommand(47017, { tls: true, edition: 'enterprise-fips' })[2];
  assert.match(ent, /chown mongod \/tmp\/appcrane-mongo\.key/);
  assert.match(ent, /chown -R mongod \/tmp\/appcrane-tls/);
  assert.match(ent, /find \/data\/db ! -user mongod -exec chown mongod:mongod \{\} \+/);
  assert.match(ent, /exec setpriv --reuid=mongod --regid=mongod --init-groups python3 \/usr\/local\/bin\/docker-entrypoint\.py mongod /);
  assert.match(ent, / --tlsFIPSMode$/);
  assert.deepEqual(mongo.editionRunArgs('enterprise-fips'), ['--user', '0']);
  const comm = mongo.serverCommand(47017, { tls: true })[2];
  assert.doesNotMatch(comm, /FIPS|setpriv|mongod:mongod/);
  assert.match(comm, /exec docker-entrypoint\.sh mongod/);
  assert.deepEqual(mongo.editionRunArgs('community'), []);
  assert.throws(() => mongo.serverCommand(47017, { edition: 'bogus' }), /unknown edition/);
});

test('the admin and probe commands find the container address without `hostname` (absent from the ubi9 image)', () => {
  const probe = mongo.readyProbeArgs('c', 47017).at(-1);
  assert.ok(probe.includes(mongo.CONTAINER_ADDR));
  assert.match(mongo.CONTAINER_ADDR, /hostname -i 2>\/dev\/null \|\| awk/);
});

// ── provision(), REST and MCP ───────────────────────────────────────────────

test('provision(scope, mongo) under require is refused before any server is started', async () => {
  process.env.APPCRANE_FIPS = 'require';
  const started = [];
  try {
    await assert.rejects(
      mdb.provision({ appId: 1, tenant: null }, 'mongo', { ops: { ensureServer: async (e) => { started.push(e); return {}; } } }),
      { code: 'FIPS_MONGO_COMMUNITY' },
    );
    assert.deepEqual(started, []);
  } finally {
    delete process.env.APPCRANE_FIPS;
  }
});

let slot = 0;
const APP = db.prepare("INSERT INTO apps (name,slug,slot,source_type,auth_mode,branch) VALUES ('Chat','fipschat',?, 'image','forward_auth','main')").run(++slot).lastInsertRowid;
const KEY = generateApiKey('dhk_user');
const OWNER_ID = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('Own','own@example.invalid','user',?,1,'human')").run(hashApiKey(KEY)).lastInsertRowid;
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(APP, OWNER_ID);

const api = express();
api.use(express.json());
api.use('/api/apps', routes.default);
api.use('/api/managed-db', routes.serversRouter);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.close(); });
const BASE = `http://127.0.0.1:${server.address().port}`;

test('REST: POST /api/apps/:slug/database {engine: mongo} under require answers 409 FIPS_MONGO_COMMUNITY with the explanation and where to fix it', async () => {
  process.env.APPCRANE_FIPS = 'require';
  try {
    const r = await fetch(`${BASE}/api/apps/fipschat/database`, { method: 'POST', headers: { 'X-API-Key': KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ engine: 'mongo' }) });
    const body = await r.json();
    assert.equal(r.status, 409, JSON.stringify(body));
    assert.equal(body.error.code, 'FIPS_MONGO_COMMUNITY');
    assert.match(body.error.message, /AppCrane will not create a managed MongoDB database on MongoDB Community/);
    assert.deepEqual(body.error.fips_mongo.missing, ['image', 'licence']);
    const g = await fetch(`${BASE}/api/managed-db/mongo-fips`, { headers: { 'X-API-Key': KEY } });
    const v = await g.json();
    assert.equal(v.refused, true);
    assert.deepEqual(v.missing, ['image', 'licence']);
  } finally {
    delete process.env.APPCRANE_FIPS;
  }
});

test('REST: the Enterprise setting is not writable with an API key (it records a person\'s licence confirmation)', async () => {
  const PA_KEY = generateApiKey('dhk_user');
  db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('Pa','pa@example.invalid','platform_admin',?,1,'human')").run(hashApiKey(PA_KEY));
  const r = await fetch(`${BASE}/api/managed-db/mongo-enterprise`, { method: 'PUT', headers: { 'X-API-Key': PA_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ acknowledge: true }) });
  assert.equal(r.status, 403);
  assert.equal((await r.json()).error.code, 'SESSION_REQUIRED');
  assert.equal(fm.enterpriseConfig(db).licence, null);
  const non = await fetch(`${BASE}/api/managed-db/mongo-enterprise`, { headers: { 'X-API-Key': KEY } });
  assert.equal(non.status, 403);
});

test('MCP: appcrane_provision_database for mongo under require passes the FIPS refusal through instead of the generic engine-failure text', async () => {
  process.env.APPCRANE_FIPS = 'require';
  try {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(OWNER_ID);
    await assert.rejects(callTool(user, 'appcrane_provision_database', { slug: 'fipschat', engine: 'mongo' }), (e) => {
      assert.match(e.message, /MongoDB Community/);
      assert.doesNotMatch(e.message, /engine's own message is withheld/);
      return true;
    });
  } finally {
    delete process.env.APPCRANE_FIPS;
  }
});

test('convertMongoServer refuses when Enterprise is not set up, when there is nothing to convert, and without confirm', async () => {
  await assert.rejects(mdb.convertMongoServer(ADMIN, { confirm: true }), { code: 'FIPS_MONGO_NOT_READY' });
  setUp();
  await assert.rejects(mdb.convertMongoServer(ADMIN, { confirm: true }), { code: 'FIPS_MONGO_NOTHING_TO_CONVERT' });
  communityServer();
  await assert.rejects(mdb.convertMongoServer(ADMIN, {}), { code: 'CONFIRM_REQUIRED' });
});

test('ensureServer(mongo) under require refuses to create a server that does not exist yet, before Docker', async () => {
  process.env.APPCRANE_FIPS = 'require';
  try {
    await assert.rejects(mdb.ensureServer('mongo'), { code: 'FIPS_MONGO_COMMUNITY' });
  } finally {
    delete process.env.APPCRANE_FIPS;
  }
});

test('GET /api/apps/:slug/database reports a MongoDB database on the Community server under FIPS', async () => {
  communityServer();
  db.prepare("INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc) VALUES (?, '', 'mongo', 'crane_fc', 'crane_fc_u', 'x')").run(APP);
  process.env.APPCRANE_FIPS = 'prefer';
  try {
    const r = await fetch(`${BASE}/api/apps/fipschat/database`, { headers: { 'X-API-Key': KEY } });
    const body = await r.json();
    assert.equal(r.status, 200, JSON.stringify(body));
    assert.deepEqual(body.mongo_fips, { mode: 'prefer', server_edition: 'community', ok: false, settings_path: fm.SETTINGS_PATH });
    assert.deepEqual(fm.mongoFipsStatus(db, env('prefer')).apps_on_community, ['fipschat']);
  } finally {
    delete process.env.APPCRANE_FIPS;
    db.prepare("DELETE FROM managed_databases WHERE engine = 'mongo'").run();
  }
});

test('Settings -> Cryptography (/api/settings/crypto) carries the Mongo state and is not claimable with Community Mongo under FIPS', async () => {
  const settingsRoutes = (await import('../server/routes/settings.js')).default;
  const s = express();
  s.use(express.json());
  s.use('/api/settings', settingsRoutes);
  s.use(errorHandler);
  const srv = await new Promise((r) => { const x = s.listen(0, '127.0.0.1', () => r(x)); });
  const PA_KEY = generateApiKey('dhk_user');
  db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('Pc','pc@example.invalid','platform_admin',?,1,'human')").run(hashApiKey(PA_KEY));
  communityServer();
  process.env.APPCRANE_FIPS = 'prefer';
  try {
    const r = await fetch(`http://127.0.0.1:${srv.address().port}/api/settings/crypto`, { headers: { 'X-API-Key': PA_KEY } });
    const body = await r.json();
    assert.equal(r.status, 200, JSON.stringify(body).slice(0, 300));
    assert.equal(body.mongo.server_edition, 'community');
    assert.equal(body.mongo.ok, false);
    assert.equal(body.claimable, false);
    assert.equal(fm.withMongoStatus({ claimable: true }, { ok: false }).claimable, false);
    assert.equal(fm.withMongoStatus({ claimable: true }, { ok: true }).claimable, true);
  } finally {
    delete process.env.APPCRANE_FIPS;
    srv.close();
  }
});
