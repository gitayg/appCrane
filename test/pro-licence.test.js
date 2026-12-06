import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// AppCrane Pro licence verification (server/pro/licence.js) and the registry
// (server/pro/index.js). Key pairs are generated here and thrown away.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-pro-licence-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.APPCRANE_PRO_DIR;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const L = await import('../server/pro/licence.js');
const pro = await import('../server/pro/index.js');
const { installId } = await import('../server/services/installCheckin.js');

after(() => { pro._setProForTests(null); rmSync(ROOT, { recursive: true, force: true }); });

function keyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, pub: publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64') };
}
const K = keyPair();
const OTHER = keyPair();
const ID = 'install-abc_123';

function sign(payload, privateKey = K.privateKey) {
  const bytes = Buffer.from(JSON.stringify(payload));
  return `appcrane-pro-1.${bytes.toString('base64url')}.${crypto.sign(null, bytes, privateKey).toString('base64url')}`;
}
const base = (over = {}) => ({ licensee: 'Example Co', install_id: ID, features: ['audit_streams', 'egress'], issued_at: '2026-01-01T00:00:00Z', expires_at: '2027-01-01T00:00:00Z', ...over });
const NOW = new Date('2026-06-01T00:00:00Z');
const T = keyPair();
const opts = (over = {}) => ({ publicKeys: [K.pub], trialKeys: [T.pub], installId: ID, now: NOW, ...over });

test('a valid licence verifies and reports its fields', () => {
  const v = L.verifyLicence(sign(base()), opts());
  assert.equal(v.valid, true, v.reason);
  assert.equal(v.licensee, 'Example Co');
  assert.equal(v.install_id, ID);
  assert.deepEqual(v.features, ['audit_streams', 'egress']);
  assert.equal(v.expires_at, '2027-01-01T00:00:00Z');
  assert.equal(v.in_grace, false);
  assert.equal(L.verifyLicence(`  ${sign(base())}\n`, opts()).valid, true, 'surrounding whitespace from a paste is fine');
});

test('the public key format is base64 of the raw 32 bytes', () => {
  assert.ok(L.publicKeyFromBase64(K.pub));
  assert.equal(L.publicKeyFromBase64('AAAA'), null);
  assert.equal(L.publicKeyFromBase64(Buffer.alloc(33).toString('base64')), null);
  assert.equal(L.GRACE_DAYS, 14);
  assert.equal(L.LICENCE_PUBLIC_KEYS.length, 1, 'exactly the owner\'s key is embedded');
  for (const k of L.LICENCE_PUBLIC_KEYS) assert.ok(L.publicKeyFromBase64(k), 'every embedded key parses as a raw 32-byte Ed25519 key');
});

test('a tampered payload fails the signature check', () => {
  const good = sign(base());
  const [p, , s] = good.split('.');
  const forged = Buffer.from(JSON.stringify(base({ features: ['audit_streams', 'egress', 'gvisor', 'coder'] }))).toString('base64url');
  const v = L.verifyLicence(`appcrane-pro-1.${forged}.${s}`, opts());
  assert.equal(v.valid, false);
  assert.match(v.reason, /signature does not match/);
  assert.deepEqual(v.features, []);
  // One flipped byte in the payload.
  const bytes = Buffer.from(p, 'base64url'); bytes[5] ^= 1;
  assert.equal(L.verifyLicence(`appcrane-pro-1.${bytes.toString('base64url')}.${s}`, opts()).valid, false);
});

test('a licence signed with another key is refused', () => {
  const v = L.verifyLicence(sign(base(), OTHER.privateKey), opts());
  assert.equal(v.valid, false);
  assert.match(v.reason, /signature does not match/);
  assert.equal(L.verifyLicence(sign(base(), OTHER.privateKey), opts({ publicKeys: [K.pub, OTHER.pub] })).valid, true, 'any configured key may sign');
});

test('no configured key means no licence is valid', () => {
  const v = L.verifyLicence(sign(base()), opts({ publicKeys: [], trialKeys: [] }));
  assert.equal(v.valid, false);
  assert.match(v.reason, /no licence public key/);
  assert.equal(L.verifyLicence(sign(base()), { installId: ID, now: NOW }).valid, false, 'the built-in keys are not this test key');
  assert.equal(L.verifyLicence(sign(base()), opts({ publicKeys: ['not a key'], trialKeys: [] })).valid, false);
  assert.match(L.verifyLicence(sign(base()), opts({ publicKeys: [] })).reason, /signature does not match/, 'a main-key licence is not accepted by a trial key');
});

test('a licence for another install is refused', () => {
  const v = L.verifyLicence(sign(base()), opts({ installId: 'some-other-install' }));
  assert.equal(v.valid, false);
  assert.match(v.reason, /different server/);
  assert.equal(L.verifyLicence(sign(base()), opts({ installId: undefined })).valid, false, 'no install ID to compare with');
});

test('expired within the grace period: valid and in grace; beyond it: invalid', () => {
  const exp = new Date('2027-01-01T00:00:00Z').getTime();
  const day = 86400000;
  const inGrace = L.verifyLicence(sign(base()), opts({ now: new Date(exp + 13 * day) }));
  assert.equal(inGrace.valid, true, inGrace.reason);
  assert.equal(inGrace.in_grace, true);
  const lastMoment = L.verifyLicence(sign(base()), opts({ now: new Date(exp + 14 * day) }));
  assert.equal(lastMoment.valid, true);
  const gone = L.verifyLicence(sign(base()), opts({ now: new Date(exp + 14 * day + 1000) }));
  assert.equal(gone.valid, false);
  assert.equal(gone.in_grace, false);
  assert.match(gone.reason, /expired on 2027-01-01/);
  assert.deepEqual(gone.features, []);
});

test('malformed input returns a reason and never throws', () => {
  const good = sign(base());
  const [, p, s] = good.split('.');
  const cases = [undefined, null, 42, {}, '', '   ', 'appcrane-pro-1', 'appcrane-pro-1..', `appcrane-pro-2.${p}.${s}`,
    `appcrane-pro-1.${p}`, `appcrane-pro-1.${p}.${s}.x`, `appcrane-pro-1.${p}!.${s}`, `appcrane-pro-1.${p}.AAAA`, 'x'.repeat(20000),
    `appcrane-pro-1.${Buffer.from('not json').toString('base64url')}.${s}`];
  for (const c of cases) {
    const v = L.verifyLicence(c, opts());
    assert.equal(v.valid, false, String(c).slice(0, 40));
    assert.equal(typeof v.reason, 'string');
    assert.deepEqual(v.features, []);
  }
  // Signed, but the payload lacks fields or is the wrong shape.
  for (const bad of [{ ...base(), licensee: '' }, { ...base(), features: 'egress' }, { ...base(), expires_at: 'soon' }, [1, 2], { ...base(), expires_at: '2025-01-01T00:00:00Z' }]) {
    const v = L.verifyLicence(sign(bad), opts());
    assert.equal(v.valid, false);
    assert.match(v.reason, /malformed/);
  }
});

// ── max_apps and trial keys ─────────────────────────────────────────────────

const trialPayload = (over = {}) => base({ trial: true, issued_at: '2026-05-20T00:00:00Z', expires_at: '2026-06-19T00:00:00Z', ...over });

test('a main-key licence without max_apps is unlimited and not a trial; max_apps is reported', () => {
  const v = L.verifyLicence(sign(base()), opts());
  assert.equal(v.valid, true, v.reason);
  assert.equal(v.trial, false);
  assert.equal(v.max_apps, null);
  assert.equal(L.verifyLicence(sign(base({ max_apps: 10 })), opts()).max_apps, 10);
  const flagged = L.verifyLicence(sign(base({ trial: true })), opts());
  assert.equal(flagged.valid, true, 'the trial flag on a main-key licence is ignored');
  assert.equal(flagged.trial, false);
  for (const bad of [0, -1, 2.5, '10']) {
    const r = L.verifyLicence(sign(base({ max_apps: bad })), opts());
    assert.equal(r.valid, false, String(bad));
    assert.match(r.reason, /malformed/);
  }
});

test('the built-in trial key list holds exactly one parseable key', () => {
  assert.deepEqual(L.TRIAL_PUBLIC_KEYS, ['AOY8bTi5IPbxKkDT3WmZw11Q4IKTnmuOU3hcT3rZkKY=']);
  assert.ok(L.publicKeyFromBase64(L.TRIAL_PUBLIC_KEYS[0]));
  assert.equal(L.TRIAL_MAX_DAYS, 31);
});

test('trial key + trial:true + 30 days is a valid trial', () => {
  const v = L.verifyLicence(sign(trialPayload(), T.privateKey), opts());
  assert.equal(v.valid, true, v.reason);
  assert.equal(v.trial, true);
  assert.equal(v.in_grace, false);
  const span31 = L.verifyLicence(sign(trialPayload({ expires_at: '2026-06-20T00:00:00Z' }), T.privateKey), opts());
  assert.equal(span31.valid, true, '31 days is the most a trial may span');
});

test('trial key + a span over 31 days is invalid', () => {
  const v = L.verifyLicence(sign(trialPayload({ expires_at: '2026-06-29T00:00:00Z' }), T.privateKey), opts());
  assert.equal(v.valid, false);
  assert.match(v.reason, /trial may last at most 31 days/);
  const justOver = L.verifyLicence(sign(trialPayload({ expires_at: '2026-06-20T00:00:01Z' }), T.privateKey), opts());
  assert.equal(justOver.valid, false, 'one second over 31 days');
  const year = L.verifyLicence(sign(base({ trial: true }), T.privateKey), opts());
  assert.equal(year.valid, false, 'a stolen trial key cannot sign a year-long licence');
});

test('trial key without trial:true is invalid', () => {
  for (const over of [{ trial: undefined }, { trial: false }, { trial: 'true' }]) {
    const v = L.verifyLicence(sign(trialPayload(over), T.privateKey), opts());
    assert.equal(v.valid, false, JSON.stringify(over));
    assert.match(v.reason, /signed with a trial key but not marked as a trial/);
  }
});

test('a trial gets no grace period', () => {
  const exp = Date.parse('2026-06-19T00:00:00Z');
  const last = L.verifyLicence(sign(trialPayload(), T.privateKey), opts({ now: new Date(exp) }));
  assert.equal(last.valid, true, last.reason);
  const after1s = L.verifyLicence(sign(trialPayload(), T.privateKey), opts({ now: new Date(exp + 1000) }));
  assert.equal(after1s.valid, false);
  assert.equal(after1s.in_grace, false);
  assert.match(after1s.reason, /the trial expired on 2026-06-19/);
  const mainKey = L.verifyLicence(sign(trialPayload()), opts({ now: new Date(exp + 1000) }));
  assert.equal(mainKey.valid, true, 'the same payload on the main key keeps its grace');
  assert.equal(mainKey.in_grace, true);
});

test('a trial is checked against the install ID like any licence', () => {
  const v = L.verifyLicence(sign(trialPayload({ install_id: 'elsewhere' }), T.privateKey), opts());
  assert.equal(v.valid, false);
  assert.match(v.reason, /different server/);
});

// ── registry ────────────────────────────────────────────────────────────────

const db = getDb();
const setLicence = (t) => db.prepare("INSERT INTO settings (key, value) VALUES ('pro_licence', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(t);
beforeEach(() => { pro._setProForTests(null); db.prepare("DELETE FROM settings WHERE key = 'pro_licence'").run(); });

test('PRO_FEATURES and has(): every feature is free, unknown names throw', async () => {
  assert.deepEqual([...pro.PRO_FEATURES], ['audit_streams', 'gvisor', 'egress', 'coder']);
  await pro.loadPro();
  for (const f of pro.PRO_FEATURES) {
    assert.equal(pro.has(f), true, f);
    assert.doesNotThrow(() => pro.requirePro(f));
  }
  assert.throws(() => pro.has('nope'), /unknown feature/);
  const s = pro.proStatus();
  assert.equal(s.enforced, false);
  for (const f of pro.PRO_FEATURES) assert.deepEqual(s.features[f], { licensed: false, source: 'builtin' });
});

test('has() and requirePro() pass for every feature with no licence, an invalid one, or a test state', async () => {
  setLicence('appcrane-pro-1.garbage.x');
  await pro.loadPro();
  pro._setProForTests({ enforced: true, has: { egress: false } });
  for (const f of pro.PRO_FEATURES) {
    assert.equal(pro.has(f), true, f);
    assert.doesNotThrow(() => pro.requirePro(f));
  }
  assert.equal(pro.proStatus().enforced, false);
});

test('loadPro reads the stored licence against this install and reports it, never the text', async () => {
  const id = installId(ROOT);
  const text = sign(base({ install_id: id, expires_at: '2099-01-01T00:00:00Z', features: ['egress', 'gvisor', 'made_up'] }));
  setLicence(text);
  pro._setProForTests({ publicKeys: [K.pub] });
  const s = await pro.loadPro();
  assert.equal(s.licence.present, true);
  assert.equal(s.licence.valid, true, s.licence.reason);
  assert.equal(s.licence.licensee, 'Example Co');
  assert.deepEqual(s.licence.features, ['egress', 'gvisor'], 'unknown names are dropped');
  assert.equal(s.features.egress.licensed, true);
  assert.equal(s.features.coder.licensed, false);
  assert.ok(!JSON.stringify(s).includes(text.split('.')[2]), 'the status carries no part of the licence text');

  assert.equal(s.licence.trial, false);
  assert.equal(s.licence.max_apps, null);
  assert.equal(pro.has('coder'), true, 'an unlicensed feature is still on');

  setLicence(sign(base({ install_id: 'copied-from-elsewhere' })));
  pro._setProForTests({ publicKeys: [K.pub] });
  const bad = await pro.loadPro();
  assert.equal(bad.licence.valid, false);
  assert.match(bad.licence.reason, /different server/);
  assert.equal(bad.features.egress.licensed, false);
});

test('loadPro reports a trial licence and its max_apps', async () => {
  const id = installId(ROOT);
  const now = Date.now();
  setLicence(sign(base({ install_id: id, trial: true, max_apps: 20, issued_at: new Date(now - 86400000).toISOString(), expires_at: new Date(now + 29 * 86400000).toISOString() }), T.privateKey));
  pro._setProForTests({ publicKeys: [K.pub], trialKeys: [T.pub] });
  const s = await pro.loadPro();
  assert.equal(s.licence.valid, true, s.licence.reason);
  assert.equal(s.licence.trial, true);
  assert.equal(s.licence.max_apps, 20);
});

test('loadPro probes the package directory; a missing one is normal and a broken one is reported', async () => {
  const dir = join(ROOT, 'pro-pkg');
  process.env.APPCRANE_PRO_DIR = dir;
  try {
    let s = await pro.loadPro();
    assert.deepEqual(s.package, { installed: false, version: null, error: null });
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'index.js'), "export const version = '2.152.0'; export const features = ['egress'];\n");
    s = await pro.loadPro();
    assert.deepEqual(s.package, { installed: true, version: '2.152.0', error: null });
    const broken = join(ROOT, 'pro-broken');
    mkdirSync(broken, { recursive: true });
    writeFileSync(join(broken, 'index.js'), 'export const = ;\n');
    process.env.APPCRANE_PRO_DIR = broken;
    s = await pro.loadPro();
    assert.equal(s.package.installed, false);
    assert.match(s.package.error, /failed to load/);
  } finally {
    delete process.env.APPCRANE_PRO_DIR;
  }
});
