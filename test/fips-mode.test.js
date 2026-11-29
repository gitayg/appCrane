import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import Database from 'better-sqlite3';

process.env.ENCRYPTION_KEY = 'b'.repeat(64);
const fips = await import('../server/services/fipsMode.js');
const enc = await import('../server/services/encryption.js');

const quiet = { warn: () => {} };
const passing = () => ({ ok: true, md5Available: false, checks: [] });
const kOn = () => ({ state: 'enabled', detail: '/proc/sys/crypto/fips_enabled is 1' });
const kOff = () => ({ state: 'disabled', detail: '/proc/sys/crypto/fips_enabled is 0' });
const kUnknown = () => ({ state: 'unknown', detail: 'absent' });

test('APPCRANE_FIPS parsing: default off, rejects unknown values', () => {
  assert.equal(fips.fipsSetting({}), 'off');
  assert.equal(fips.fipsSetting({ APPCRANE_FIPS: ' Require ' }), 'require');
  assert.throws(() => fips.fipsSetting({ APPCRANE_FIPS: 'yes' }), /must be one of/);
});

test('require refuses to start when getFips() is 0', () => {
  assert.throws(
    () => fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'require' }, getFips: () => 0, check: passing, log: quiet }),
    (e) => e.code === 'FIPS_REQUIRED' && /getFips\(\) is 0/.test(e.message),
  );
});

test('require starts when getFips() is 1 and the self-check passes; refuses when MD5 is still available', () => {
  const r = fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: passing, log: quiet });
  assert.equal(r.fipsActive, true);
  assert.deepEqual(r.problems, []);
  assert.throws(
    () => fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: () => ({ ok: true, md5Available: true, checks: [] }), log: quiet }),
    /MD5 is available/,
  );
});

test('prefer and off never refuse', () => {
  const warned = [];
  const r = fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'prefer' }, getFips: () => 0, check: passing, kernel: kOn, log: { warn: (m) => warned.push(m) } });
  assert.equal(r.fipsActive, false);
  assert.equal(warned.length, 1);
  assert.equal(fips.enforceFipsAtStartup({ env: {}, getFips: () => 0 }).checked, false);
});

test('the real self-check passes its known-answer vectors here and detects MD5 as available (non-FIPS Node)', () => {
  const sc = fips.selfCheck();
  assert.equal(sc.ok, true, JSON.stringify(sc.checks));
  assert.deepEqual(sc.checks.map((c) => c.name), ['sha256', 'hmac-sha256', 'pbkdf2-hmac-sha256', 'aes-256-gcm', 'csprng']);
  assert.equal(sc.md5Available, crypto.getFips() !== 1);
});

test('the self-check reports MD5 unavailable when createHash(md5) throws, and a broken algorithm fails', () => {
  const real = crypto.createHash;
  const fake = Object.create(crypto);
  fake.createHash = (alg, ...r) => { if (alg === 'md5') throw new Error('unsupported'); return real.call(crypto, alg, ...r); };
  assert.equal(fips.selfCheck(fake).md5Available, false);
  const broken = Object.create(crypto);
  broken.pbkdf2Sync = () => Buffer.alloc(64);
  const sc = fips.selfCheck(broken);
  assert.equal(sc.ok, false);
  assert.equal(sc.checks.find((c) => c.name === 'pbkdf2-hmac-sha256').ok, false);
  assert.throws(() => fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: () => sc, log: quiet }), /pbkdf2-hmac-sha256 failed/);
});

test('cryptoStatus counts legacy password hashes and never returns one', () => {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE users (id INTEGER PRIMARY KEY, password_hash TEXT); CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_by INTEGER, updated_at TEXT)');
  const salt = 'a'.repeat(32);
  const legacy = `${salt}:${crypto.scryptSync('x', salt, 64).toString('hex')}`;
  const pb = enc.hashPassword('x');
  for (const h of [legacy, legacy, pb, null, 'junk']) db.prepare('INSERT INTO users (password_hash) VALUES (?)').run(h);
  const s = fips.cryptoStatus(db, { env: { APPCRANE_FIPS: 'prefer' }, getFips: () => 0 });
  assert.equal(s.mode, 'prefer');
  assert.equal(s.fipsActive, false);
  assert.equal(s.openssl, process.versions.openssl);
  assert.deepEqual(s.legacy.map((l) => [l.id, l.count]), [['password-scrypt', 2], ['password-unreadable', 1]]);
  assert.equal(s.claimable, false);
  const text = JSON.stringify(s);
  assert.ok(!text.includes(legacy.slice(33, 60)) && !text.includes(pb.split('$')[3]), 'no hash material in the status');
});

test('kernelFips reads /proc/sys/crypto/fips_enabled: 1 enabled, 0 disabled, absent or odd content unknown', () => {
  assert.equal(fips.kernelFips({ read: () => '1\n' }).state, 'enabled');
  assert.equal(fips.kernelFips({ read: () => '0\n' }).state, 'disabled');
  const absent = fips.kernelFips({ read: () => { throw Object.assign(new Error('nope'), { code: 'ENOENT' }); } });
  assert.equal(absent.state, 'unknown');
  assert.match(absent.detail, /does not exist/);
  assert.equal(fips.kernelFips({ read: () => 'yes' }).state, 'unknown');
  const here = fips.kernelFips();
  if (process.platform !== 'linux') assert.equal(here.state, 'unknown');
});

test('APPCRANE_FIPS_HOST: default report; require refuses unless the kernel flag is 1, in any APPCRANE_FIPS mode', () => {
  assert.equal(fips.fipsHostSetting({}), 'report');
  assert.throws(() => fips.fipsHostSetting({ APPCRANE_FIPS_HOST: 'yes' }), /must be one of/);
  for (const mode of ['off', 'prefer', 'require']) {
    for (const kernel of [kOff, kUnknown]) {
      assert.throws(
        () => fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: mode, APPCRANE_FIPS_HOST: 'require' }, getFips: () => 1, check: passing, kernel, log: quiet }),
        (e) => e.code === 'FIPS_HOST_REQUIRED' && /not in FIPS mode/.test(e.message),
        `${mode} with kernel ${kernel().state}`,
      );
    }
  }
  const r = fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'require', APPCRANE_FIPS_HOST: 'require' }, getFips: () => 1, check: passing, kernel: kOn, log: quiet });
  assert.deepEqual(r.hostProblems, []);
});

test('APPCRANE_FIPS_HOST=report: a non-FIPS kernel is a warning under prefer and require, never a refusal', () => {
  for (const mode of ['prefer', 'require']) {
    const warned = [];
    const r = fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: mode }, getFips: () => 1, check: passing, kernel: kOff, log: { warn: (m) => warned.push(m) } });
    assert.deepEqual(r.problems, []);
    assert.equal(r.hostProblems.length, 1);
    assert.match(warned.join('\n'), /host kernel FIPS mode is disabled/);
  }
  const off = fips.enforceFipsAtStartup({ env: {}, getFips: () => 0, kernel: kOff, log: { warn: () => assert.fail('off warns') } });
  assert.equal(off.checked, false);
});

test('the getFips() refusal names the fix for this kind of Node: no flags on a shared-OpenSSL (RHEL) build, scripts/fips-enable.sh (or OPENSSL_CONF by hand) on a bundled one', () => {
  const msg = (sharedOpenssl) => {
    try {
      fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'require' }, getFips: () => 0, check: passing, kernel: kOn, sharedOpenssl, log: quiet });
    } catch (e) { return e.message; }
    return assert.fail('did not refuse');
  };
  const shared = msg(true);
  assert.match(shared, /system OpenSSL/);
  assert.match(shared, /do NOT\s+pass --enable-fips or --force-fips/);
  assert.doesNotMatch(shared, /OPENSSL_MODULES/);
  const bundled = msg(false);
  assert.match(bundled, /bundles its own OpenSSL/);
  assert.match(bundled, /OPENSSL_CONF/);
  assert.match(bundled, /OPENSSL_MODULES/);
  assert.match(bundled, /sudo scripts\/fips-enable\.sh/);
  assert.match(bundled, /default_properties = fips=yes/);
  assert.doesNotMatch(bundled, /--enable-fips or --force-fips, which/);
  assert.equal(fips.isSharedOpenssl({ variables: { node_shared_openssl: true } }), true);
  assert.equal(fips.isSharedOpenssl({ variables: { node_shared_openssl: 'true' } }), true);
  assert.equal(fips.isSharedOpenssl({ variables: { node_shared_openssl: 'false' } }), false);
  assert.equal(fips.isSharedOpenssl({ variables: {} }), false);
});

test('cryptoStatus shows the kernel flag, the Node hint, the scanner and the components outside this process', () => {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE users (id INTEGER PRIMARY KEY, password_hash TEXT); CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_by INTEGER, updated_at TEXT)');
  const base = { env: { APPCRANE_FIPS: 'prefer' }, getFips: () => 1, check: passing, sharedOpenssl: false };
  const clean = fips.cryptoStatus(db, { ...base, kernel: kOn, gvisor: { platformDefault: 'runc', apps: [] }, scanner: { image: 'registry.example.test/trivy-fips:1', isDefault: false } });
  assert.deepEqual(clean.warnings, []);
  assert.equal(clean.claimable, true);
  assert.equal(clean.kernelFips.state, 'enabled');
  assert.equal(clean.hostSetting, 'report');
  assert.match(clean.nodeFipsHint, /OPENSSL_CONF/);
  assert.deepEqual(clean.outsideThisProcess.map((x) => x.id).sort(), ['caddy', 'claude-code', 'docker', 'gvisor', 'host', 'images', 'mongo', 'trivy']);

  const off = fips.cryptoStatus(db, { ...base, kernel: kOff, gvisor: { platformDefault: 'runc', apps: [] }, scanner: { image: 'registry.example.test/trivy-fips:1', isDefault: false } });
  assert.deepEqual(off.warnings.map((w) => w.id), ['host-kernel']);
  assert.equal(off.claimable, false);
  const unknown = fips.cryptoStatus(db, { ...base, kernel: kUnknown, gvisor: { platformDefault: 'runc', apps: [] }, scanner: { image: 'x/y:1', isDefault: false } });
  assert.deepEqual(unknown.warnings.map((w) => w.id), ['host-kernel']);
  assert.equal(unknown.claimable, true, 'an unreadable flag is shown, not counted against the claim');

  const upstream = fips.cryptoStatus(db, { ...base, kernel: kOn, gvisor: { platformDefault: 'runc', apps: [] }, scanner: { image: 'aquasec/trivy:0.74.0', isDefault: true } });
  assert.match(upstream.warnings.find((w) => w.id === 'scanner-image').detail, /APPCRANE_TRIVY_IMAGE/);
  assert.equal(upstream.claimable, false);
  const bad = fips.cryptoStatus(db, { ...base, kernel: kOn, scanner: { error: 'APPCRANE_TRIVY_IMAGE is not a valid image reference: x' } });
  assert.match(bad.warnings.find((w) => w.id === 'scanner-image').detail, /not a valid image reference/);
  assert.equal(bad.claimable, false);
  const runscDefault = fips.cryptoStatus(db, { ...base, kernel: kOn, gvisor: { platformDefault: 'runsc', apps: [{ slug: 'a1', source: 'platform' }] }, scanner: { image: 'x/y:1', isDefault: false } });
  assert.deepEqual(runscDefault.warnings, [], 'apps under gVisor are outside the claim, not a warning');
  assert.equal(runscDefault.claimable, true);
  assert.deepEqual(runscDefault.gvisor.apps, [{ slug: 'a1', source: 'platform' }]);
});

test('cryptoStatus marks Caddy as a FIPS build only when its status says so, and passes the DB image report through', () => {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE users (id INTEGER PRIMARY KEY, password_hash TEXT); CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_by INTEGER, updated_at TEXT)');
  const images = { mode: 'prefer', engines: [{ engine: 'postgres', image: 'x', fips: true }], servers: [] };
  const ok = fips.cryptoStatus(db, { env: { APPCRANE_FIPS: 'prefer' }, getFips: () => 0, caddy: { ok: true, detail: 'Go Cryptographic Module v1.0.0 (CMVP #5247), fips140=on' }, images });
  const c = ok.outsideThisProcess.find((x) => x.id === 'caddy');
  assert.equal(c.satisfied, true);
  assert.match(c.detail, /CMVP #5247/);
  assert.deepEqual(ok.images, images);
  const no = fips.cryptoStatus(db, { env: { APPCRANE_FIPS: 'prefer' }, getFips: () => 0, caddy: { ok: false, detail: 'built without GOFIPS140' } });
  assert.equal(no.outsideThisProcess.find((x) => x.id === 'caddy').satisfied, undefined);
  assert.match(no.outsideThisProcess.find((x) => x.id === 'caddy').detail, /validated Go cryptographic module/);
});
