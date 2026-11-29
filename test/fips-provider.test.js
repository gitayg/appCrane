import { test } from 'node:test';
import assert from 'node:assert/strict';
import Database from 'better-sqlite3';

process.env.ENCRYPTION_KEY = 'b'.repeat(64);
const fp = await import('../server/services/fipsProvider.js');
const fips = await import('../server/services/fipsMode.js');

const DIR = '/opt/appcrane/fips/3.5.9';
const SO = `${DIR}/lib/ossl-modules/fips.so`;
const MAPS = [
  'aaaa-bbbb r-xp 00000000 08:01 1234 /usr/local/bin/node',
  `ffff8000-ffff9000 r-xp 00000000 08:01 99 ${SO}`,
  '7ffd-7ffe rw-p 00000000 00:00 0 [stack]',
].join('\n');
const BUILDINFO = 'provider_version=3.5.9\ncmvp_certificate=5586\nfips_so_sha256=abc123\n';
const PROVIDER_ENV = '# pin\nFIPS_PROVIDER_VERSION=3.5.9\nFIPS_CMVP_CERT=5586\n';
const files = (extra = {}) => (p) => {
  const all = { [`${DIR}/BUILDINFO`]: BUILDINFO, '/pin/provider.env': PROVIDER_ENV, ...extra };
  if (!(p in all)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
  return all[p];
};
const info = (over = {}) => fp.fipsProviderInfo({ env: { OPENSSL_CONF: `${DIR}/openssl.cnf` }, maps: () => MAPS, read: files(), hash: () => 'abc123', providerEnvPath: '/pin/provider.env', ...over });

test('loadedFipsModule finds the mapped fips.so, and nothing in maps without one', () => {
  assert.equal(fp.loadedFipsModule(MAPS), SO);
  assert.equal(fp.loadedFipsModule('aaaa-bbbb r-xp 0 0 0 /usr/lib/libcrypto.so.3\n'), null);
  assert.equal(fp.loadedFipsModule('aaaa-bbbb r-xp 0 0 0 /opt/x/notfips.so.bak\n'), null);
  assert.equal(fp.loadedFipsModule(''), null);
});

test("AppCrane's provider: mapped from /opt/appcrane/fips/<v>, hash equal to BUILDINFO -> bundled, version and certificate from BUILDINFO", () => {
  const i = info();
  assert.equal(i.loadedFrom, SO);
  assert.equal(i.bundled, true);
  assert.equal(i.version, '3.5.9');
  assert.equal(i.cmvpCertificate, '5586');
  assert.equal(i.buildinfoMismatch, false);
  assert.equal(i.outdated, false);
  assert.equal(i.opensslConf, `${DIR}/openssl.cnf`);
  assert.match(fp.describeProvider(true, i), /OpenSSL FIPS Provider 3\.5\.9 \(CMVP #5586\), AppCrane's build, loaded from \/opt\/appcrane\/fips\/3\.5\.9/);
});

test('a fips.so that does not match its BUILDINFO is reported as modified, not as AppCrane\'s', () => {
  const i = info({ hash: () => 'different' });
  assert.equal(i.bundled, false);
  assert.equal(i.buildinfoMismatch, true);
  assert.equal(i.version, null);
});

test('a provider from elsewhere (no BUILDINFO) is shown by path; no /proc (macOS) shows nothing', () => {
  const other = info({ maps: () => 'a-b r-xp 0 0 0 /usr/lib64/ossl-modules/fips.so' });
  assert.equal(other.loadedFrom, '/usr/lib64/ossl-modules/fips.so');
  assert.equal(other.bundled, false);
  assert.equal(other.buildinfoMismatch, false);
  assert.match(fp.describeProvider(true, other), /not AppCrane's build/);
  const none = info({ maps: () => { throw new Error('ENOENT'); } });
  assert.equal(none.loadedFrom, null);
  assert.equal(none.mapsReadable, false);
  assert.match(fp.describeProvider(true, none), /not visible/);
  assert.equal(fp.describeProvider(false, none), 'default (crypto.getFips() = 0)');
});

test('an installed provider older than the one this release pins is outdated', () => {
  const i = info({ read: files({ '/pin/provider.env': 'FIPS_PROVIDER_VERSION=3.6.1\nFIPS_CMVP_CERT=9999\n' }) });
  assert.equal(i.bundled, true);
  assert.equal(i.outdated, true);
  assert.equal(i.pinnedVersion, '3.6.1');
});

test('the repo pin (scripts/fips/provider.env) parses and names the version and certificate', () => {
  const i = fp.fipsProviderInfo({ maps: () => '' });
  assert.match(i.pinnedVersion, /^3\.\d+\.\d+$/);
  assert.match(i.pinnedCertificate, /^\d+$/);
});

const passing = () => ({ ok: true, md5Available: false, checks: [] });
const kOn = () => ({ state: 'enabled', detail: '1' });
const quiet = { warn: () => {}, info: () => {} };

test('require refuses a mapped fips.so that does not match its BUILDINFO; prefer warns', () => {
  const modified = () => info({ hash: () => 'different' });
  assert.throws(
    () => fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: passing, kernel: kOn, provider: modified, log: quiet }),
    (e) => e.code === 'FIPS_REQUIRED' && /does not match the SHA-256 in its BUILDINFO/.test(e.message),
  );
  const warns = [];
  const r = fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'prefer' }, getFips: () => 1, check: passing, kernel: kOn, provider: modified, log: { warn: (m) => warns.push(m), info: () => {} } });
  assert.equal(r.checked, true);
  assert.ok(warns.some((w) => /BUILDINFO/.test(w)));
  const ok = fips.enforceFipsAtStartup({ env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: passing, kernel: kOn, provider: () => info(), log: quiet });
  assert.equal(ok.provider.bundled, true);
});

test('cryptoStatus carries the provider, names it in the Provider row, and a modified or outdated one is a warning', () => {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE users (id INTEGER PRIMARY KEY, password_hash TEXT); CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, updated_by INTEGER, updated_at TEXT)');
  const base = { env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: passing, kernel: kOn, sharedOpenssl: false, gvisor: { platformDefault: 'runc', apps: [] }, scanner: { image: 'registry.example.test/trivy-fips:1', isDefault: false } };
  const good = fips.cryptoStatus(db, { ...base, provider: () => info() });
  assert.equal(good.fipsProvider.bundled, true);
  assert.match(good.provider, /OpenSSL FIPS Provider 3\.5\.9 \(CMVP #5586\)/);
  assert.equal(good.warnings.some((w) => w.id.startsWith('provider-')), false);
  assert.equal(good.claimable, true);
  const bad = fips.cryptoStatus(db, { ...base, provider: () => info({ hash: () => 'different' }) });
  assert.ok(bad.warnings.some((w) => w.id === 'provider-modified'));
  assert.equal(bad.claimable, false);
  const old = fips.cryptoStatus(db, { ...base, provider: () => info({ read: files({ '/pin/provider.env': 'FIPS_PROVIDER_VERSION=3.6.1\nFIPS_CMVP_CERT=9999\n' }) }) });
  assert.ok(old.warnings.some((w) => w.id === 'provider-outdated' && /3\.6\.1/.test(w.detail)));
});
