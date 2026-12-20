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

// ── v2: hybrid Ed25519 + ML-DSA-65 ──────────────────────────────────────────

function hybridPair() {
  const ed = crypto.generateKeyPairSync('ed25519');
  const ml = crypto.generateKeyPairSync('ml-dsa-65');
  return {
    edPriv: ed.privateKey, mlPriv: ml.privateKey,
    entry: {
      ed25519: ed.publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64'),
      mldsa65: ml.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    },
  };
}
const HA = hybridPair();
const HB = hybridPair();
const HT = hybridPair();

function sign2(payload, edPriv = HA.edPriv, mlPriv = HA.mlPriv) {
  const bytes = Buffer.from(JSON.stringify(payload));
  const e = crypto.sign(null, bytes, edPriv).toString('base64url');
  const m = crypto.sign(null, bytes, mlPriv).toString('base64url');
  return `appcrane-pro-2.${bytes.toString('base64url')}.${e}.${m}`;
}
const opts2 = (over = {}) => opts({ hybridKeys: [HA.entry], trialHybridKeys: [HT.entry], ...over });

test('the built-in hybrid keys parse and never share an Ed25519 key with a v1 list', () => {
  const v1 = [...L.LICENCE_PUBLIC_KEYS, ...L.TRIAL_PUBLIC_KEYS].map((k) => Buffer.from(k, 'base64'));
  for (const e of [...L.LICENCE_HYBRID_KEYS, ...L.TRIAL_HYBRID_KEYS]) {
    assert.ok(L.publicKeyFromBase64(e.ed25519), 'ed25519 half parses');
    assert.ok(L.mldsaKeyFromBase64(e.mldsa65), 'mldsa65 half parses');
    assert.ok(!v1.some((b) => b.equals(Buffer.from(e.ed25519, 'base64'))), 'hybrid Ed25519 key is not a v1 key');
  }
  assert.equal(L.LICENCE_HYBRID_KEYS.length, 1);
  assert.equal(L.TRIAL_HYBRID_KEYS.length, 1);
});

test('a valid v2 licence verifies with both signatures from one configured entry', () => {
  const v = L.verifyLicence(sign2(base({ max_apps: 7 })), opts2());
  assert.equal(v.valid, true, v.reason);
  assert.equal(v.licensee, 'Example Co');
  assert.equal(v.trial, false);
  assert.equal(v.max_apps, 7);
  assert.equal(v.format, 2);
  assert.equal(L.verifyLicence(sign(base()), opts2()).format, 1);
  const noHybrid = L.verifyLicence(sign2(base()), opts({ hybridKeys: [], trialHybridKeys: [] }));
  assert.equal(noHybrid.valid, false, 'v1 keys alone never accept a v2 licence');
});

test('v2 with a tampered payload is refused', () => {
  const [pre, p, e, m] = sign2(base()).split('.');
  const bytes = Buffer.from(p, 'base64url'); bytes[5] ^= 1;
  const v = L.verifyLicence(`${pre}.${bytes.toString('base64url')}.${e}.${m}`, opts2());
  assert.equal(v.valid, false);
  assert.match(v.reason, /signature does not match/);
  assert.deepEqual(v.features, []);
});

test('v2 with only the Ed25519 signature valid is refused', () => {
  const other = crypto.generateKeyPairSync('ml-dsa-65').privateKey;
  const v = L.verifyLicence(sign2(base(), HA.edPriv, other), opts2());
  assert.equal(v.valid, false);
  assert.match(v.reason, /signature does not match/);
  const otherEd = crypto.generateKeyPairSync('ed25519').privateKey;
  assert.equal(L.verifyLicence(sign2(base(), otherEd, HA.mlPriv), opts2()).valid, false, 'only the ML-DSA signature valid');
});

test('v2 signatures from two different configured entries are refused', () => {
  const both = opts2({ hybridKeys: [HA.entry, HB.entry] });
  assert.equal(L.verifyLicence(sign2(base(), HB.edPriv, HB.mlPriv), both).valid, true, 'any configured entry may sign');
  const mixed = L.verifyLicence(sign2(base(), HA.edPriv, HB.mlPriv), both);
  assert.equal(mixed.valid, false);
  assert.match(mixed.reason, /signature does not match/);
  assert.equal(L.verifyLicence(sign2(base(), HB.edPriv, HA.mlPriv), both).valid, false);
});

test('v2 trial entries follow the trial rules', () => {
  const ok = L.verifyLicence(sign2(trialPayload(), HT.edPriv, HT.mlPriv), opts2());
  assert.equal(ok.valid, true, ok.reason);
  assert.equal(ok.trial, true);
  const notMarked = L.verifyLicence(sign2(trialPayload({ trial: undefined }), HT.edPriv, HT.mlPriv), opts2());
  assert.match(notMarked.reason, /signed with a trial key but not marked as a trial/);
  const long = L.verifyLicence(sign2(base({ trial: true }), HT.edPriv, HT.mlPriv), opts2());
  assert.match(long.reason, /trial may last at most 31 days/);
  const exp = Date.parse('2026-06-19T00:00:00Z');
  const late = L.verifyLicence(sign2(trialPayload(), HT.edPriv, HT.mlPriv), opts2({ now: new Date(exp + 1000) }));
  assert.match(late.reason, /the trial expired on 2026-06-19/);
  assert.equal(L.verifyLicence(sign2(trialPayload()), opts2()).trial, false, 'a main entry is not a trial');
  const mixed = L.verifyLicence(sign2(trialPayload(), HT.edPriv, HA.mlPriv), opts2());
  assert.equal(mixed.valid, false, 'trial Ed25519 + main ML-DSA');
});

test('v1 stays valid alongside hybrid keys; v2 fails closed without ML-DSA support', () => {
  const v1 = L.verifyLicence(sign(base()), opts2());
  assert.equal(v1.valid, true, v1.reason);
  const off = L.verifyLicence(sign2(base()), opts2({ mldsaSupported: false }));
  assert.equal(off.valid, false);
  assert.match(off.reason, /cannot verify ML-DSA-65/);
  assert.equal(L.verifyLicence(sign(base()), opts2({ mldsaSupported: false })).valid, true, 'v1 unaffected');
});

test('malformed v2 input returns a reason and never throws', () => {
  const [, p, e, m] = sign2(base()).split('.');
  const bad = [`appcrane-pro-2.${p}.${e}`, `appcrane-pro-2.${p}.${e}.${m}.x`, `appcrane-pro-2.${p}.AAAA.${m}`,
    `appcrane-pro-2.${p}.${e}.AAAA`, `appcrane-pro-1.${p}.${e}.${m}`, `appcrane-pro-2.${p}.${e}.${m}!`];
  for (const c of bad) {
    const v = L.verifyLicence(c, opts2());
    assert.equal(v.valid, false, c.slice(0, 60));
    assert.equal(typeof v.reason, 'string');
  }
  for (const entry of [{}, { ed25519: HA.entry.ed25519 }, { ed25519: HA.entry.ed25519, mldsa65: HA.entry.ed25519 }, { ed25519: 'x', mldsa65: HA.entry.mldsa65 }, null, 'str']) {
    const v = L.verifyLicence(sign2(base()), opts2({ hybridKeys: [entry], trialHybridKeys: [] }));
    assert.equal(v.valid, false, JSON.stringify(entry));
    assert.match(v.reason, /no hybrid licence public key/);
  }
});

test('a v2 licence stripped of its ML-DSA part and relabelled v1 is refused', () => {
  const [, p, e] = sign2(base()).split('.');
  const stripped = `appcrane-pro-1.${p}.${e}`;
  const unpadded = { ...HA.entry, ed25519: HA.entry.ed25519.replace(/=+$/, '') };
  assert.notEqual(unpadded.ed25519, HA.entry.ed25519, 'same key bytes, different string');
  const v = L.verifyLicence(stripped, opts2({ publicKeys: [K.pub, HA.entry.ed25519], hybridKeys: [unpadded] }));
  assert.equal(v.valid, false);
  assert.match(v.reason, /hybrid/);
  const [, tp, te] = sign2(trialPayload(), HT.edPriv, HT.mlPriv).split('.');
  const t = L.verifyLicence(`appcrane-pro-1.${tp}.${te}`, opts2({ trialKeys: [T.pub, HT.entry.ed25519] }));
  assert.equal(t.valid, false, 'the same holds for a trial hybrid entry');
  const cross = L.verifyLicence(`appcrane-pro-1.${tp}.${te}`, opts2({ publicKeys: [K.pub, HT.entry.ed25519] }));
  assert.equal(cross.valid, false, 'a trial hybrid Ed25519 key in the main v1 list is excluded too');
});

test('a v1 licence under a v1-only key still verifies with hybrid entries configured', () => {
  const v = L.verifyLicence(sign(base()), opts2({ publicKeys: [K.pub, HA.entry.ed25519] }));
  assert.equal(v.valid, true, v.reason);
  assert.equal(v.format, 1);
  const t = L.verifyLicence(sign(trialPayload(), T.privateKey), opts2({ trialKeys: [T.pub, HT.entry.ed25519] }));
  assert.equal(t.valid, true, t.reason);
  assert.equal(t.trial, true);
});

test('whitespace inside a pasted licence (e-mail wrapping) is ignored', () => {
  const v2 = sign2(base());
  assert.ok(v2.length > 4000 && v2.length < L.MAX_TEXT, `v2 length ${v2.length}`);
  const wrapped = v2.match(/.{1,76}/g).join('\r\n');
  assert.ok(wrapped.includes('\r\n'));
  const v = L.verifyLicence(wrapped, opts2());
  assert.equal(v.valid, true, v.reason);
  assert.equal(v.format, 2);
  const messy = sign(base()).match(/.{1,20}/g).join(' \t\n');
  assert.equal(L.verifyLicence(messy, opts2()).valid, true, 'v1 with spaces, tabs and newlines');
});

// ── registry ────────────────────────────────────────────────────────────────

const db = getDb();
const setLicence = (t) => db.prepare("INSERT INTO settings (key, value) VALUES ('pro_licence', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(t);
beforeEach(() => { pro._setProForTests(null); db.prepare("DELETE FROM settings WHERE key = 'pro_licence'").run(); });

test('PRO_FEATURES and has(): every feature but backups, sso and embedding is free, unknown names throw', async () => {
  assert.deepEqual([...pro.PRO_FEATURES], ['audit_streams', 'gvisor', 'egress', 'coder', 'backups', 'sso', 'embedding']);
  assert.deepEqual([...pro.LICENSED_FEATURES], ['backups', 'sso', 'embedding']);
  await pro.loadPro();
  for (const f of pro.PRO_FEATURES.filter((x) => !pro.LICENSED_FEATURES.includes(x))) {
    assert.equal(pro.has(f), true, f);
    assert.doesNotThrow(() => pro.requirePro(f));
  }
  assert.equal(pro.has('backups'), false, 'no licence: no backups');
  assert.equal(pro.has('sso'), false, 'no licence: no outside sign-in');
  assert.equal(pro.has('embedding'), false, 'no licence: no embedding');
  assert.throws(() => pro.has('nope'), /unknown feature/);
  const s = pro.proStatus();
  assert.equal(s.enforced, false);
  for (const f of pro.PRO_FEATURES.filter((x) => !pro.LICENSED_FEATURES.includes(x))) assert.deepEqual(s.features[f], { licensed: false, source: 'builtin' });
  assert.deepEqual(s.features.backups, { licensed: false, source: 'licence', requires_licence: true });
  assert.deepEqual(s.features.sso, { licensed: false, source: 'licence', requires_licence: true });
  assert.deepEqual(s.features.embedding, { licensed: false, source: 'licence', requires_licence: true });
});

test('has() and requirePro() pass for every free feature with no licence, an invalid one, or a test state', async () => {
  setLicence('appcrane-pro-1.garbage.x');
  await pro.loadPro();
  pro._setProForTests({ enforced: true, has: { egress: false } });
  for (const f of pro.PRO_FEATURES.filter((x) => !pro.LICENSED_FEATURES.includes(x))) {
    assert.equal(pro.has(f), true, f);
    assert.doesNotThrow(() => pro.requirePro(f));
  }
  assert.equal(pro.has('backups'), false, 'an invalid licence does not unlock backups');
  assert.equal(pro.has('sso'), false, 'an invalid licence does not unlock outside sign-in');
  assert.equal(pro.has('embedding'), false, 'an invalid licence does not unlock embedding');
  assert.equal(pro.proStatus().enforced, false);
});

test('backups: refused with 402 PRO_REQUIRED without a valid licence, on with any valid one (trial and grace included)', async () => {
  let err;
  try { pro.requirePro('backups'); } catch (e) { err = e; }
  assert.equal(err?.statusCode ?? err?.status, 402);
  assert.equal(err.code, 'PRO_REQUIRED');
  assert.match(err.message, /^Backups need an AppCrane Pro licence\./);
  assert.match(err.message, /Restoring, downloading and listing existing backups stay free/);
  assert.equal(err.publicDetails.feature, 'backups');
  assert.match(err.publicDetails.contact_url, /^https:\/\/appcrane\.dev\/contact\.html#pro-licence$/);

  const id = installId(ROOT);
  pro._setProForTests({ publicKeys: [K.pub] });
  // A licence whose features list does not name backups still unlocks them.
  setLicence(sign(base({ install_id: id, expires_at: '2099-01-01T00:00:00Z', features: ['egress'] })));
  assert.equal(pro.has('backups'), true);
  assert.doesNotThrow(() => pro.requirePro('backups'));
  assert.equal(pro.proStatus().features.backups.licensed, true);

  // Expired 3 days ago: inside the 14-day grace, still valid.
  const ago = (d) => new Date(Date.now() - d * 86400000).toISOString();
  setLicence(sign(base({ install_id: id, issued_at: ago(400), expires_at: ago(3) })));
  assert.equal(pro.has('backups'), true, 'grace counts as licensed');
  setLicence(sign(base({ install_id: id, issued_at: ago(400), expires_at: ago(30) })));
  assert.equal(pro.has('backups'), false, 'past the grace: no backups');
  setLicence(sign(base({ install_id: 'copied-from-elsewhere', expires_at: '2099-01-01T00:00:00Z' })));
  assert.equal(pro.has('backups'), false, 'another server\'s licence: no backups');

  // The test hook, in the style of _setAppLimitForTests.
  db.prepare("DELETE FROM settings WHERE key = 'pro_licence'").run();
  pro._setLicensedForTests(true);
  assert.equal(pro.has('backups'), true);
  pro._setLicensedForTests(null);
  assert.equal(pro.has('backups'), false);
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
