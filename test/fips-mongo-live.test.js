import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import crypto from 'crypto';

// Managed MongoDB under APPCRANE_FIPS=require, end to end against real images,
// through AppCrane's own code (managedDb.provision / convertMongoServer and
// fipsMongo.updateEnterpriseSetting with the real image measurement):
//   1. FIPS off: app A gets a database on Community (mongo:8.0) and writes;
//   2. require: app B is refused with FIPS_MONGO_COMMUNITY (image, licence,
//      convert missing);
//   3. Community refused as an Enterprise image by measurement;
//   4. the pinned ubi9 Enterprise image is measured and the licence confirmed;
//      B is still refused, now only for the conversion;
//   5. convert: the shared server restarts on Enterprise with
//      "FIPS 140 mode activated", A reads what it wrote on Community;
//   6. B is provisioned on Enterprise and writes and reads.
// It pulls mongodb/mongodb-enterprise-server (about 300 MB), so it runs only
// with APPCRANE_LIVE_MONGO_ENTERPRISE=1.

const execFileAsync = promisify(execFile);
const LIVE = process.env.APPCRANE_LIVE_MONGO_ENTERPRISE === '1';
const skip = LIVE ? false : 'set APPCRANE_LIVE_MONGO_ENTERPRISE=1 to run against real MongoDB images';
const ENTERPRISE = process.env.APPCRANE_LIVE_MONGO_ENTERPRISE_IMAGE || 'mongodb/mongodb-enterprise-server:8.0.38-ubi9';

const SUFFIX = crypto.randomBytes(4).toString('hex');
const PREFIX = `crane-fipsmgo-${SUFFIX}`;
process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-fipsmgo-'));
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.MANAGED_DB_CONTAINER_PREFIX = PREFIX;
process.env.MANAGED_DB_MONGO_PORT = String(48300 + (parseInt(SUFFIX, 16) % 250));
delete process.env.APPCRANE_FIPS;

const { initDb, getDb } = await import('../server/db.js');
const mdb = await import('../server/services/managedDb.js');
const mgo = await import('../server/services/managedMongo.js');
const fm = await import('../server/services/fipsMongo.js');

let A;
let B;
let ADMIN;
before(() => {
  initDb(process.env.DATA_DIR);
  const db = getDb();
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('memory_admission_mode', 'off')").run();
  const ins = db.prepare('INSERT INTO apps (name, slug, slot) VALUES (?, ?, ?)');
  A = Number(ins.run('Fips A', `fipsa-${SUFFIX}`, 911).lastInsertRowid);
  B = Number(ins.run('Fips B', `fipsb-${SUFFIX}`, 912).lastInsertRowid);
  ADMIN = { id: Number(db.prepare("INSERT INTO users (name, email, role, active, kind) VALUES ('Ada', 'ada@example.invalid', 'platform_admin', 1, 'human')").run().lastInsertRowid), email: 'ada@example.invalid' };
});
after(async () => {
  if (LIVE) {
    await mdb.stopServer('mongo').catch(() => {});
    await execFileAsync('docker', ['rm', '-f', `${PREFIX}-mongo`]).catch(() => {});
  }
  delete process.env.APPCRANE_FIPS;
  try { rmSync(process.env.DATA_DIR, { recursive: true, force: true }); } catch (_) {}
});

async function asApp(network, conn, script) {
  const url = `mongodb://${conn.username}:${conn.password}@${conn.host}:${conn.port}/${conn.database}`;
  return new Promise((resolve) => {
    const child = execFile('docker', ['run', '--rm', '-i', '--network', network, '--add-host', 'host.docker.internal:host-gateway',
      '--entrypoint', 'sh', mgo.MONGO_IMAGE, '-c', `exec mongosh ${JSON.stringify(url)} --quiet --file /dev/stdin`],
    { timeout: 180000 }, (err, stdout, stderr) => resolve({ ok: !err, out: `${stdout || ''}${stderr || ''}`.trim() }));
    child.stdin.end(script);
  });
}

test('Community refused under require, Enterprise measured and confirmed, server converted on its data, new database on Enterprise', { skip, timeout: 1800000 }, async () => {
  const { ensureAppNetwork } = await import('../server/services/docker.js');
  const network = await ensureAppNetwork();

  const a = await mdb.provision({ appId: A }, 'mongo');
  const w = await asApp(network, a, 'db.things.insertOne({ _id: 1, v: "written-on-community" }); print("WROTE");');
  assert.match(w.out, /WROTE/, w.out);
  assert.equal(fm.serverEdition(), 'community');

  process.env.APPCRANE_FIPS = 'require';
  await assert.rejects(mdb.provision({ appId: B }, 'mongo'), (e) => {
    assert.equal(e.code, 'FIPS_MONGO_COMMUNITY');
    assert.deepEqual(e.publicDetails.fips_mongo.missing, ['image', 'licence', 'convert']);
    console.log(`refusal: ${e.message}`);
    return true;
  });

  const { stdout: digests } = await execFileAsync('docker', ['image', 'inspect', '--format', '{{index .RepoDigests 0}}', mgo.MONGO_IMAGE]);
  await assert.rejects(fm.verifyEnterpriseImage(digests.trim()), (e) => {
    assert.equal(e.code, 'FIPS_MONGO_NOT_ENTERPRISE');
    console.log(`community measured: ${e.message}`);
    return true;
  });

  const view = await fm.updateEnterpriseSetting({ image: ENTERPRISE, acknowledge: true, reference: 'EA-TEST-1' }, ADMIN);
  console.log(`verified: ${JSON.stringify(view.verified)}`);
  assert.equal(view.ready, true);
  assert.equal(view.verified.fips_log, 'FIPS 140 mode activated');
  await assert.rejects(mdb.provision({ appId: B }, 'mongo'), (e) => {
    assert.deepEqual(e.publicDetails.fips_mongo.missing, ['convert']);
    return true;
  });

  await mdb.convertMongoServer(ADMIN, { confirm: true });
  assert.equal(fm.serverEdition(), 'enterprise-fips');
  const { stdout: img } = await execFileAsync('docker', ['inspect', '-f', '{{.Config.Image}} {{index .Config.Labels "appcrane-mongo-edition"}}', `${PREFIX}-mongo`]);
  assert.equal(img.trim(), `${ENTERPRISE} enterprise-fips`);
  const { stdout: logs } = await execFileAsync('docker', ['logs', `${PREFIX}-mongo`], { maxBuffer: 32 * 1024 * 1024 });
  assert.match(logs, /FIPS 140 mode activated/);

  const r = await asApp(network, a, 'print("READ " + JSON.stringify(db.things.findOne({ _id: 1 })));');
  assert.match(r.out, /READ \{"_id":1,"v":"written-on-community"\}/, r.out);

  const b = await mdb.provision({ appId: B }, 'mongo');
  const rb = await asApp(network, b, 'db.t.insertOne({ v: "on-enterprise" }); print("B " + db.t.countDocuments());');
  assert.match(rb.out, /B 1/, rb.out);
  const audit = getDb().prepare("SELECT detail FROM audit_log WHERE action = 'mongo-enterprise-convert' ORDER BY id").all().map((x) => JSON.parse(x.detail).phase);
  assert.deepEqual(audit, ['start', 'done']);
});
