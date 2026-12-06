import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// Every failed sign-in leaves a 'login-failed' audit row (event login.failed),
// driven over the real HTTP routes: the second-factor step, the enrolment step,
// the per-IP limiter, the stuffing throttle and the account lockout. The row
// names the method and reason and never the password, code or token.

const DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-signin-fail-audit-'));
process.env.DATA_DIR = DATA_DIR;
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { hashPassword, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const totp = await import('../server/services/totp.js');
const mfa = await import('../server/services/mfa.js');
const config = await import('../server/services/signinRisk/config.js');
const stuffing = await import('../server/services/signinRisk/stuffing.js');
const audit = await import('../server/middleware/audit.js');
initDb();
const db = getDb();

const httpApp = express();
httpApp.set('trust proxy', true);
httpApp.use(express.json());
httpApp.use('/api/identity/mfa', (await import('../server/routes/mfa.js')).default);
httpApp.use('/api/identity', (await import('../server/routes/identity.js')).default);
httpApp.use(errorHandler);
const server = await new Promise((r) => { const s = httpApp.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); rmSync(DATA_DIR, { recursive: true, force: true }); });

const PASSWORD = 'a long enough password';
let ipSeq = 0;
const nextIp = () => `10.${30 + Math.floor(ipSeq / 60000)}.${Math.floor((++ipSeq % 60000) / 250)}.${ipSeq % 250}`;

function mkUser(role = 'user') {
  const tag = randomBytes(4).toString('hex');
  const id = db.prepare("INSERT INTO users (name, email, username, role, password_hash, api_key_hash, active, kind) VALUES (?, ?, ?, ?, ?, ?, 1, 'human')")
    .run(`s${tag}`, `s${tag}@t.test`, `s${tag}`, role, hashPassword(PASSWORD), hashApiKey(`k-${tag}`)).lastInsertRowid;
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}
function enroll(user) {
  const { secret } = mfa.startEnrollment(db, user);
  const r = mfa.activateEnrollment(db, user, totp.totp(totp.base32Decode(secret), Date.now() - 30_000));
  assert.equal(r.ok, true);
  return secret;
}
async function post(path, body, ip = nextIp()) {
  const res = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}
const login = (u, { password = PASSWORD, ip } = {}) => post('/api/identity/login', { login: u.username, password }, ip);

let mark = 0;
beforeEach(() => {
  mark = db.prepare('SELECT COALESCE(MAX(id), 0) AS m FROM audit_log').get().m;
  stuffing._resetStuffingForTests();
  mfa._resetMfaRateLimitsForTests();
  audit._resetLoginAuditDedupeForTests?.();
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('auth_mfa_required', 'off')").run();
  db.prepare('DELETE FROM settings WHERE key = ?').run(config.POLICY_KEY);
  config.writePolicy(db, { lockout_threshold: 50, stuffing_accounts: 1000 }, null);
});

const failedRows = () => db.prepare("SELECT * FROM audit_log WHERE action = 'login-failed' AND id > ? ORDER BY id").all(mark)
  .map((r) => ({ ...r, d: JSON.parse(r.detail) }));
function assertNoSecret(rows, ...secrets) {
  for (const r of rows) for (const s of secrets) {
    if (s) assert.ok(!r.detail.includes(s), `audit detail leaks a submitted secret: ${r.detail}`);
  }
}

test('wrong second-factor code at /mfa/verify is a login-failed row', async () => {
  const u = mkUser();
  const secret = enroll(u);
  const step1 = await login(u);
  assert.equal(step1.status, 401);
  const code = totp.totp(totp.base32Decode(secret)) === '000000' ? '111111' : '000000';
  const r = await post('/api/identity/mfa/verify', { mfa_token: step1.body.mfa_token, code });
  assert.equal(r.status, 400);
  assert.equal(r.body.error.code, 'INVALID_CODE', 'user-facing answer unchanged');
  const rows = failedRows().filter((x) => x.user_id === u.id);
  assert.equal(rows.length, 1, JSON.stringify(failedRows()));
  assert.equal(rows[0].d.reason, 'bad_mfa_code');
  assert.match(rows[0].d.method, /^password\+/);
  assert.ok(rows[0].d.ip);
  assertNoSecret(rows, code, step1.body.mfa_token, PASSWORD);
  const factor = db.prepare("SELECT * FROM audit_log WHERE action = 'mfa-failed' AND user_id = ? AND id > ?").all(u.id, mark);
  assert.equal(factor.length, 1, 'the factor-level mfa-failed row is still written alongside');
});

test('an unknown or expired mfa_token at /mfa/verify is a login-failed row', async () => {
  const bogus = randomBytes(32).toString('base64url');
  const r = await post('/api/identity/mfa/verify', { mfa_token: bogus, code: '123456' });
  assert.equal(r.status, 400);
  assert.equal(r.body.error.code, 'MFA_TOKEN_INVALID');
  const rows = failedRows();
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].d.reason, 'mfa_token_invalid');
  assert.equal(rows[0].user_id, null);
  assertNoSecret(rows, bogus, '123456');
});

test('second-factor rate limit at /mfa/verify is a login-failed row', async () => {
  const u = mkUser();
  enroll(u);
  const s1 = await login(u);
  for (let i = 0; i < mfa.RATE.perUser; i++) await post('/api/identity/mfa/verify', { mfa_token: s1.body.mfa_token, code: '000001' });
  const s2 = await login(u);
  const r = await post('/api/identity/mfa/verify', { mfa_token: s2.body.mfa_token, code: '000001' });
  assert.equal(r.status, 429);
  assert.equal(r.body.error.code, 'RATE_LIMITED');
  const limited = failedRows().filter((x) => x.user_id === u.id && x.d.reason === 'rate_limited');
  assert.equal(limited.length, 1, JSON.stringify(failedRows()));
  assert.match(limited[0].d.method, /^password\+/);
});

test('wrong code at /mfa/enroll/confirm during sign-in is a login-failed row', async () => {
  const u = mkUser('platform_admin');
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('auth_mfa_required', 'admins')").run();
  const step1 = await login(u);
  assert.equal(step1.status, 401);
  assert.equal(step1.body.error.code, 'MFA_ENROLL_REQUIRED');
  const start = await post('/api/identity/mfa/enroll/start', { mfa_token: step1.body.mfa_token });
  assert.equal(start.status, 200, JSON.stringify(start.body));
  const good = totp.totp(totp.base32Decode(start.body.secret));
  const bad = good === '000000' ? '111111' : '000000';
  const r = await post('/api/identity/mfa/enroll/confirm', { mfa_token: step1.body.mfa_token, code: bad });
  assert.equal(r.status, 400);
  assert.equal(r.body.error.code, 'INVALID_CODE');
  const rows = failedRows().filter((x) => x.user_id === u.id);
  assert.equal(rows.length, 1, JSON.stringify(failedRows()));
  assert.equal(rows[0].d.reason, 'bad_enroll_code');
  assert.equal(rows[0].d.method, 'password+totp-enroll');
  assertNoSecret(rows, bad, good, start.body.secret, step1.body.mfa_token);

  const gone = await post('/api/identity/mfa/enroll/confirm', { mfa_token: randomBytes(32).toString('base64url'), code: '123456' });
  assert.equal(gone.status, 400);
  assert.equal(gone.body.error.code, 'MFA_TOKEN_INVALID');
  assert.equal(failedRows().filter((x) => x.d.reason === 'mfa_token_invalid' && x.d.method === 'password+totp-enroll').length, 1);
});

test('the per-IP password limiter refusal is a login-failed row', async () => {
  const u = mkUser();
  const ip = '10.99.9.9';
  for (let i = 0; i < 5; i++) await login(u, { password: `wrong-${i}`, ip });
  const before = failedRows().length;
  const r = await login(u, { ip });
  assert.equal(r.status, 429);
  assert.equal(r.body.error.code, 'RATE_LIMITED');
  const rows = failedRows().slice(before);
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].d.reason, 'rate_limited');
  assert.equal(rows[0].d.method, 'password');
  assert.equal(rows[0].d.ip, ip);
  assertNoSecret(rows, PASSWORD);
});

test('the credential-stuffing throttle refusal is a login-failed row', async () => {
  config.writePolicy(db, { lockout_threshold: 50, stuffing_accounts: 3, stuffing_logins_per_minute: 1 }, null);
  for (let i = 0; i < 3; i++) await login(mkUser(), { password: 'wrong', ip: `10.88.1.${i + 1}` });
  const fresh = mkUser();
  assert.equal((await login(fresh, { ip: '10.88.1.200' })).status, 200);
  const before = failedRows().length;
  const r = await login(fresh, { ip: '10.88.1.200' });
  assert.equal(r.status, 429);
  assert.equal(r.body.error.code, 'RATE_LIMITED');
  const rows = failedRows().slice(before);
  assert.equal(rows.length, 1, JSON.stringify(rows));
  assert.equal(rows[0].d.reason, 'rate_limited');
  assert.equal(rows[0].user_id, fresh.id);
  assertNoSecret(rows, PASSWORD);
});

test('a refusal while the account is locked is a login-failed row, deduplicated per minute', async () => {
  config.writePolicy(db, { lockout_threshold: 3, stuffing_accounts: 1000 }, null);
  const u = mkUser();
  for (let i = 0; i < 3; i++) await login(u, { password: 'wrong' });
  const before = failedRows().length;
  const r = await login(u);
  assert.equal(r.status, 429);
  assert.equal(r.body.error.code, 'SIGNIN_LOCKED');
  const again = await login(u);
  assert.equal(again.status, 429);
  const rows = failedRows().slice(before);
  assert.equal(rows.length, 1, `one row per subject per minute: ${JSON.stringify(rows)}`);
  assert.equal(rows[0].d.reason, 'locked');
  assert.equal(rows[0].user_id, u.id);
  assertNoSecret(rows, PASSWORD);
});

test('new login-failed rows reach the events view as login.failed', async () => {
  const bogus = randomBytes(32).toString('base64url');
  await post('/api/identity/mfa/verify', { mfa_token: bogus, code: '123456' });
  const row = failedRows().at(-1);
  assert.ok(row, 'audit row written');
  const ev = db.prepare("SELECT * FROM events WHERE kind = 'login.failed' ORDER BY id DESC").get();
  assert.ok(ev, 'login.failed event');
  assert.match(ev.summary, /mfa_token_invalid/);
});

test('an audit write that throws never breaks the sign-in answer', async () => {
  db.exec("CREATE TRIGGER block_login_failed BEFORE INSERT ON audit_log WHEN NEW.action = 'login-failed' BEGIN SELECT RAISE(ABORT, 'audit down'); END");
  try {
    const r = await post('/api/identity/mfa/verify', { mfa_token: randomBytes(32).toString('base64url'), code: '123456' });
    assert.equal(r.status, 400);
    assert.equal(r.body.error.code, 'MFA_TOKEN_INVALID');
  } finally {
    db.exec('DROP TRIGGER block_login_failed');
  }
});

test('a folded refusal is counted on the next row for that key', async () => {
  const key = `t:${randomBytes(4).toString('hex')}`;
  for (let i = 0; i < 3; i++) audit.auditLogin(null, 'failed', { method: 'password', reason: 'locked' }, { dedupeKey: key, dedupeMs: 30 });
  assert.equal(failedRows().length, 1);
  await new Promise((r) => setTimeout(r, 40));
  audit.auditLogin(null, 'failed', { method: 'password', reason: 'locked' }, { dedupeKey: key, dedupeMs: 30 });
  const rows = failedRows();
  assert.equal(rows.length, 2);
  assert.equal(rows[1].d.suppressed_since_last, 2);
});
