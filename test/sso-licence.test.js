import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'child_process';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';
import http from 'http';
import net from 'net';
import crypto from 'crypto';
import Database from 'better-sqlite3';

// Sign-in through an outside identity provider needs an AppCrane Pro licence
// (v2.189.0, services/ssoLicence.js): OIDC (Google, Microsoft, Okta presets),
// SAML and SCIM. A server without one keeps AppCrane's own sign-in: password and
// two-factor, API keys, and forward_auth in front of every app. Saved settings
// stay, and nobody whose account came from SSO is locked out: a platform admin
// sets them a password, an API key sets one through "Have an API key?", and a
// platform admin with neither gets a key on the host (crane regenerate-key).
//
// Two real server processes: one with no licence, one preloaded with the test
// licence hook (test/fixtures/licensed.mjs). The first half of the file also
// checks the services in-process. The login limiter allows 5 attempts a minute
// per IP, so each server gets at most 4 password logins.

const REPO = fileURLToPath(new URL('..', import.meta.url));
const ENCRYPTION_KEY = 'f'.repeat(64);
const CRANE_DOMAIN = 'crane.example.com';
const CLIENT_ID = 'crane-sso-licence-test';
const ALICE_PW = 'alice-password-0001';
const NEW_PW = 'a-brand-new-password-0002';

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-sso-licence-inproc-'));
process.env.ENCRYPTION_KEY = ENCRYPTION_KEY;
process.env.LOG_LEVEL = 'error';

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const rnd = (p) => `${p}_${crypto.randomBytes(16).toString('hex')}`;
const strip = (s) => String(s).replace(/\x1b\[[0-9;]*m/g, '');

// ---- in-process: the services --------------------------------------------

const { initDb, getDb } = await import('../server/db.js');
initDb();
const pro = await import('../server/pro/index.js');
const { ssoLicensed, ssoLicence, assertSsoLicensed, SSO_LICENCE_NOTICE } = await import('../server/services/ssoLicence.js');
const authPolicy = await import('../server/services/authPolicy.js');
const { methodsFor } = await import('../server/services/stepUp.js');
const { createLink } = await import('../server/services/itSetup/links.js');
const changes = await import('../server/services/itSetup/changes.js');
const { POPUP_FAILURE_REASONS } = await import('../server/utils/ssoPopup.js');
const { SSO_ERROR_TEXT } = await import('../studio-web/src/components/sso/ssoErrorText.ts');

test('ssoLicence: 402 PRO_REQUIRED without a licence, the block says why; a licence turns it on', () => {
  pro._setLicensedForTests(false);
  try {
    assert.equal(ssoLicensed(), false);
    let err;
    try { assertSsoLicensed(); } catch (e) { err = e; }
    assert.equal(err?.status, 402);
    assert.equal(err.code, 'PRO_REQUIRED');
    assert.match(err.message, /^Single sign-on needs an AppCrane Pro licence\./);
    assert.match(err.message, /password and two-factor/);
    const block = ssoLicence();
    assert.equal(block.licensed, false);
    assert.equal(block.notice, SSO_LICENCE_NOTICE);
    assert.match(block.contact_url, /^https:\/\/appcrane\.dev\//);
    pro._setLicensedForTests(true);
    assert.equal(ssoLicensed(), true);
    assert.doesNotThrow(() => assertSsoLicensed());
    assert.deepEqual(ssoLicence(), { ...block, licensed: true, notice: null });
  } finally { pro._setLicensedForTests(null); }
});

test('the sign-in page and the popup explain an unlicensed server the same way', () => {
  assert.equal(SSO_ERROR_TEXT.unlicensed, POPUP_FAILURE_REASONS.unlicensed);
  assert.match(POPUP_FAILURE_REASONS.unlicensed, /AppCrane Pro licence/);
  assert.match(POPUP_FAILURE_REASONS.unlicensed, /platform admin to set one/);
});

test('authPolicy: without a licence a saved provider does not count, so "Require SSO sign-in" is not in force', () => {
  const db = getDb();
  const set = (k, v) => db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(k, v);
  set('oidc_enabled', '1'); set('oidc_discovery_url', 'https://idp.example.com'); set('oidc_client_id', 'x');
  db.prepare("DELETE FROM settings WHERE key = 'auth_sso_only'").run();
  try {
    pro._setLicensedForTests(false);
    assert.equal(authPolicy.ssoProviderSaved(db), true);
    assert.equal(authPolicy.ssoProviderConfigured(db), false);
    assert.equal(authPolicy.ssoRequired(db), false);
    pro._setLicensedForTests(true);
    assert.equal(authPolicy.ssoProviderConfigured(db), true);
    assert.equal(authPolicy.ssoRequired(db), true);
  } finally {
    pro._setLicensedForTests(null);
    db.prepare("DELETE FROM settings WHERE key LIKE 'oidc_%'").run();
  }
});

test('step-up: without a licence an SSO user is not offered an IdP re-login; one with a password gets the password', () => {
  const db = getDb();
  const set = (k, v) => db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(k, v);
  set('oidc_enabled', '1'); set('oidc_discovery_url', 'https://idp.example.com'); set('oidc_client_id', 'x'); set('saml_enabled', '1');
  const ins = db.prepare("INSERT INTO users (name, email, role, sso_sub, saml_name_id, password_hash, active) VALUES (?, ?, 'user', ?, ?, ?, 1)");
  const ssoOnly = ins.run('Sso Only', 'ssoonly@example.com', 'sub-1', null, null).lastInsertRowid;
  const samlPw = ins.run('Saml Pw', 'samlpw@example.com', null, 'saml-1', 'x').lastInsertRowid;
  try {
    pro._setLicensedForTests(true);
    assert.deepEqual(methodsFor(db, ssoOnly), ['oidc']);
    assert.deepEqual(methodsFor(db, samlPw), ['saml']);
    pro._setLicensedForTests(false);
    assert.deepEqual(methodsFor(db, ssoOnly), []);
    assert.deepEqual(methodsFor(db, samlPw), ['password']);
  } finally {
    pro._setLicensedForTests(null);
    db.prepare("DELETE FROM settings WHERE key LIKE 'oidc_%' OR key = 'saml_enabled'").run();
  }
});

test('IT setup link: an OIDC, SAML or SCIM change is not applied without a licence, and is with one', () => {
  const db = getDb();
  const admin = db.prepare("INSERT INTO users (name, email, role, active) VALUES ('it admin', 'itadmin@example.com', 'platform_admin', 1)").run().lastInsertRowid;
  const { id: linkId } = createLink({ label: 'Acme IT', scopes: ['oidc', 'scim'], userId: admin });
  const oidcId = changes.stageChange(linkId, 'oidc', { enabled: true, discovery_url: 'https://idp.example.com', client_id: 'acme' });
  db.prepare('UPDATE it_setup_changes SET test_ok = 1 WHERE id = ?').run(oidcId);
  const scimId = changes.stageChange(linkId, 'scim', { enabled: true });
  try {
    pro._setLicensedForTests(false);
    for (const id of [oidcId, scimId]) {
      let err;
      try { changes.applyChange(changes.getChange(linkId, id)); } catch (e) { err = e; }
      assert.equal(err?.status, 402, `change ${id}`);
      assert.equal(err.code, 'PRO_REQUIRED');
    }
    assert.equal(db.prepare("SELECT value FROM settings WHERE key = 'oidc_enabled'").get(), undefined, 'nothing was written');
    assert.equal(db.prepare("SELECT value FROM settings WHERE key = 'scim_enabled'").get(), undefined, 'nothing was written');
    pro._setLicensedForTests(true);
    changes.applyChange(changes.getChange(linkId, oidcId));
    assert.equal(db.prepare("SELECT value FROM settings WHERE key = 'oidc_enabled'").get().value, '1');
  } finally {
    pro._setLicensedForTests(null);
    db.prepare("DELETE FROM settings WHERE key LIKE 'oidc_%' OR key = ?").run(authPolicy.SSO_SETTING_KEY);
  }
});

// ---- the real server -----------------------------------------------------

async function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

// A stub OIDC IdP that counts what reaches it: an unlicensed server must never
// ask it for anything.
let idp, idpBase;
const idpHits = [];
function startIdp() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      idpHits.push(req.url);
      const url = new URL(req.url, idpBase);
      const json = (o) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
      if (url.pathname === '/.well-known/openid-configuration') {
        return json({ issuer: idpBase, authorization_endpoint: `${idpBase}/authorize`, token_endpoint: `${idpBase}/token`, jwks_uri: `${idpBase}/jwks` });
      }
      if (url.pathname === '/jwks') return json({ keys: [] });
      res.writeHead(404); res.end();
    });
    srv.listen(0, '127.0.0.1', () => { idpBase = `http://127.0.0.1:${srv.address().port}`; resolve(srv); });
  });
}

async function startServer({ licensed }) {
  const { hashPassword } = await import('../server/services/encryption.js');
  const dataDir = mkdtempSync(join(tmpdir(), `crane-sso-licence-${licensed ? 'on' : 'off'}-`));
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const args = licensed ? ['--import', './test/fixtures/licensed.mjs', 'server/index.js'] : ['server/index.js'];
  const child = spawn(process.execPath, args, {
    cwd: REPO,
    env: {
      ...process.env,
      DATA_DIR: dataDir, PORT: String(port), HOST: '127.0.0.1',
      ENCRYPTION_KEY, CRANE_DOMAIN, LOG_LEVEL: 'error',
      APPCRANE_PR_POLL_DISABLED: '1', APPCRANE_GH_MCP_DISABLED: '1',
    },
    stdio: 'ignore',
  });
  for (let i = 0; i < 120; i++) {
    try { const r = await fetch(`${base}/api/info`); if (r.ok) break; } catch (_) { /* booting */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  const K = { adminKey: rnd('dhk_admin'), adminSess: rnd('sess'), scim: rnd('scim') };
  const ids = {};
  const db = new Database(join(dataDir, 'deployhub.db'));
  const ins = db.prepare("INSERT INTO users (name, email, role, api_key_hash, password_hash, sso_sub, active, kind) VALUES (?, ?, ?, ?, ?, ?, 1, 'human')");
  ids.admin = ins.run('admin', 'admin@example.com', 'platform_admin', sha(K.adminKey), hashPassword('admin-password-0001'), null).lastInsertRowid;
  ids.alice = ins.run('Alice', 'alice@example.com', 'user', null, hashPassword(ALICE_PW), null).lastInsertRowid;
  // Accounts SSO created: no password, no API key.
  ids.carol = ins.run('Carol', 'carol@example.com', 'user', null, null, 'carol-sub').lastInsertRowid;
  ids.dave = ins.run('Dave', 'dave@example.com', 'platform_admin', null, null, 'dave-sub').lastInsertRowid;
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now','+1 day'))").run(ids.admin, sha(K.adminSess));
  const set = db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)');
  // A provider saved and on, "Require SSO sign-in" at its default (on).
  set.run('oidc_enabled', '1');
  set.run('oidc_discovery_url', idpBase);
  set.run('oidc_client_id', CLIENT_ID);
  set.run('oidc_provider_name', 'Okta');
  set.run('saml_enabled', '1');
  set.run('saml_idp_sso_url', 'https://idp.example.com/saml');
  set.run('saml_provider_name', 'Okta SAML');
  set.run('scim_enabled', '1');
  set.run('scim_token_hash', sha(K.scim));
  const appId = db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES ('crm', 'crm', 7, 'managed', 'main')").run().lastInsertRowid;
  db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'user')").run(appId, ids.alice);
  db.close();
  const q = (sql, ...a) => { const d = new Database(join(dataDir, 'deployhub.db')); try { return d.prepare(sql).get(...a); } finally { d.close(); } };
  async function call(method, path, { token, apiKey, body, form, headers = {} } = {}) {
    const h = { ...headers };
    if (token) h.Authorization = `Bearer ${token}`;
    if (apiKey) h['X-API-Key'] = apiKey;
    let payload;
    if (form) { h['Content-Type'] = 'application/x-www-form-urlencoded'; payload = new URLSearchParams(form).toString(); }
    else if (body !== undefined) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
    const res = await fetch(base + path, { method, headers: h, redirect: 'manual', body: payload });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch (_) {}
    return { status: res.status, body: json, text, location: res.headers.get('location') || '', res };
  }
  return { child, dataDir, base, K, ids, q, call };
}

let off, on;
before(async () => {
  idp = await startIdp();
  off = await startServer({ licensed: false });
  on = await startServer({ licensed: true });
});

after(() => {
  for (const s of [off, on]) {
    try { s?.child.kill(); } catch (_) {}
    try { rmSync(s?.dataDir, { recursive: true, force: true }); } catch (_) {}
  }
  try { idp?.close(); } catch (_) {}
  try { rmSync(process.env.DATA_DIR, { recursive: true, force: true }); } catch (_) {}
});

// ---- unlicensed ------------------------------------------------------------

test('unlicensed: /config reports SSO off with the reason, so the sign-in page hides the buttons', async () => {
  const o = await off.call('GET', '/api/auth/oidc/config');
  assert.equal(o.status, 200);
  assert.equal(o.body.enabled, false);
  assert.equal(o.body.reason, 'unlicensed');
  assert.match(o.body.help, /ask a platform admin to set one/);
  assert.match(o.body.help, /Have an API key\?/);
  const s = await off.call('GET', '/api/auth/saml/config');
  assert.equal(s.body.enabled, false);
  assert.equal(s.body.reason, 'unlicensed');
});

test('unlicensed: OIDC start and callback send the browser back to /login with the reason, and never reach the IdP', async () => {
  const hits = idpHits.length;
  const start = await off.call('GET', '/api/auth/oidc/start?redirect=/applications');
  assert.equal(start.status, 302);
  assert.equal(start.location, `https://${CRANE_DOMAIN}/login?sso_error=unlicensed`);
  const popup = await off.call('GET', '/api/auth/oidc/start?mode=popup');
  assert.equal(popup.status, 200);
  assert.ok(popup.text.includes(POPUP_FAILURE_REASONS.unlicensed), 'the popup page names the reason');
  const cb = await off.call('GET', '/api/auth/oidc/callback?code=abc&state=def');
  assert.equal(cb.status, 302);
  assert.equal(cb.location, `https://${CRANE_DOMAIN}/login?sso_error=unlicensed`);
  assert.equal(idpHits.length, hits, 'the IdP was contacted');
  assert.ok(off.q("SELECT id FROM audit_log WHERE action = 'login-failed' AND detail LIKE '%unlicensed%'"), 'the refusal was not audited');
});

test('unlicensed: SAML start and callback send the browser back to /login with the reason', async () => {
  const start = await off.call('GET', '/api/auth/saml/start');
  assert.equal(start.status, 302);
  assert.equal(start.location, `https://${CRANE_DOMAIN}/login?saml_error=unlicensed`);
  const cb = await off.call('POST', '/api/auth/saml/callback', { form: { SAMLResponse: Buffer.from('<x/>').toString('base64'), RelayState: '' } });
  assert.equal(cb.status, 302);
  assert.equal(cb.location, `https://${CRANE_DOMAIN}/login?saml_error=unlicensed`);
});

test('unlicensed: saving OIDC, SAML or SCIM settings is 402 PRO_REQUIRED and changes nothing; the saved values stay', async () => {
  const t = off.K.adminSess;
  for (const [method, path, body] of [
    ['PUT', '/api/auth/oidc/config', { enabled: true, discovery_url: 'https://accounts.google.com/.well-known/openid-configuration', client_id: 'google', provider_name: 'Google' }],
    ['PUT', '/api/auth/oidc/config', { enabled: false }],
    ['POST', '/api/auth/oidc/test', { discovery_url: idpBase }],
    ['PUT', '/api/auth/saml/config', { enabled: true, idp_sso_url: 'https://x.example.com', provider_name: 'X' }],
    ['PUT', '/api/auth/scim/config', { enabled: true }],
    ['POST', '/api/auth/scim/token', {}],
  ]) {
    const r = await off.call(method, path, { token: t, body });
    assert.equal(r.status, 402, `${method} ${path}: ${r.status} ${r.text}`);
    assert.equal(r.body?.error?.code, 'PRO_REQUIRED', `${method} ${path}`);
    assert.match(r.body.error.message, /Single sign-on needs an AppCrane Pro licence/);
  }
  assert.equal(off.q("SELECT value FROM settings WHERE key = 'oidc_discovery_url'").value, idpBase);
  assert.equal(off.q("SELECT value FROM settings WHERE key = 'oidc_enabled'").value, '1');
  assert.equal(off.q("SELECT value FROM settings WHERE key = 'scim_token_hash'").value, sha(off.K.scim));
  const ac = await off.call('GET', '/api/auth/oidc/admin-config', { token: t });
  assert.equal(ac.status, 200);
  assert.equal(ac.body.enabled, true, 'the saved settings are shown as saved');
  assert.equal(ac.body.sso_licence.licensed, false);
  assert.match(ac.body.sso_licence.notice, /Single sign-on needs an AppCrane Pro licence/);
  assert.equal((await off.call('GET', '/api/auth/saml/admin-config', { token: t })).body.sso_licence.licensed, false);
  assert.equal((await off.call('GET', '/api/auth/scim/config', { token: t })).body.sso_licence.licensed, false);
});

test('unlicensed: the SCIM API answers a valid token with 402 and a SCIM error; a bad token is still 401', async () => {
  const r = await off.call('GET', '/api/scim/v2/Users', { token: off.K.scim });
  assert.equal(r.status, 402);
  assert.deepEqual(r.body.schemas, ['urn:ietf:params:scim:api:messages:2.0:Error']);
  assert.match(r.body.detail, /Single sign-on needs an AppCrane Pro licence/);
  assert.equal((await off.call('GET', '/api/scim/v2/Users', { token: 'scim_wrong' })).status, 401);
});

test('unlicensed: password sign-in works although "Require SSO sign-in" is on; two-factor still applies to admins', async () => {
  const a = await off.call('POST', '/api/identity/login', { body: { login: 'alice@example.com', password: ALICE_PW } });
  assert.equal(a.status, 200, a.text);
  assert.ok(a.body.token);
  const adm = await off.call('POST', '/api/identity/login', { body: { login: 'admin@example.com', password: 'admin-password-0001' } });
  assert.equal(adm.status, 401, adm.text);
  assert.equal(adm.body.error.code, 'MFA_ENROLL_REQUIRED', 'a platform admin still needs two-factor');

  // forward_auth in front of an app: AppCrane's own sign-in, never gated.
  const v = await off.call('GET', '/api/identity/verify?app=crm&prefix=/crm', { token: a.body.token });
  assert.equal(v.status, 200, v.text);
  assert.equal(v.res.headers.get('x-appcrane-app-role'), 'user');
});

test('unlicensed, SSO-only user: a platform admin sets a password, then they sign in with it', async () => {
  const r = await off.call('PUT', `/api/users/${off.ids.carol}/password`, { token: off.K.adminSess, body: { password: NEW_PW } });
  assert.equal(r.status, 200, r.text);
  const l = await off.call('POST', '/api/identity/login', { body: { login: 'carol@example.com', password: NEW_PW } });
  assert.equal(l.status, 200, l.text);
  assert.ok(l.body.token);
});

test('unlicensed, SSO-only platform admin: crane regenerate-key on the host, then "Have an API key?" sets a password', async () => {
  const out = strip(execFileSync(process.execPath, ['cli/index.js', 'regenerate-key', '--email', 'dave@example.com'], {
    cwd: REPO, env: { ...process.env, DATA_DIR: off.dataDir, ENCRYPTION_KEY, LOG_LEVEL: 'error', HOME: off.dataDir }, encoding: 'utf8',
  }));
  const key = /New API Key: (\S+)/.exec(out)?.[1];
  assert.ok(key, out);
  const r = await off.call('POST', '/api/identity/set-password', { apiKey: key, body: { password: NEW_PW } });
  assert.equal(r.status, 200, r.text);
  assert.ok(r.body.token, 'set-password signs them in');
  assert.ok(off.q('SELECT password_hash FROM users WHERE id = ?', off.ids.dave).password_hash, 'no password was set');
});

test('crane sso enforce status says why single sign-on is off', () => {
  const out = strip(execFileSync(process.execPath, ['cli/index.js', 'sso', 'enforce', 'status'], {
    cwd: REPO, env: { ...process.env, DATA_DIR: off.dataDir, ENCRYPTION_KEY, LOG_LEVEL: 'error', HOME: off.dataDir }, encoding: 'utf8',
  }));
  assert.match(out, /Require SSO sign-in: on/);
  assert.match(out, /no valid AppCrane Pro licence, so single sign-on is off and password sign-in works/);
});

// ---- licensed: as before ---------------------------------------------------

test('licensed: /config shows the button, start goes to the IdP, "Require SSO sign-in" is in force', async () => {
  const o = await on.call('GET', '/api/auth/oidc/config');
  assert.equal(o.body.enabled, true);
  assert.equal(o.body.reason, undefined);
  assert.equal((await on.call('GET', '/api/auth/saml/config')).body.enabled, true);
  const start = await on.call('GET', '/api/auth/oidc/start');
  assert.equal(start.status, 302);
  assert.ok(start.location.startsWith(`${idpBase}/authorize?`), start.location);
  const l = await on.call('POST', '/api/identity/login', { body: { login: 'alice@example.com', password: ALICE_PW } });
  assert.equal(l.status, 403, l.text);
  assert.equal(l.body.error.code, 'SSO_REQUIRED');
});

test('licensed: settings save, and the SCIM API answers', async () => {
  const r = await on.call('PUT', '/api/auth/oidc/config', {
    token: on.K.adminSess,
    body: { enabled: true, discovery_url: idpBase, client_id: CLIENT_ID, provider_name: 'Okta 2' },
  });
  assert.equal(r.status, 200, r.text);
  assert.equal(on.q("SELECT value FROM settings WHERE key = 'oidc_provider_name'").value, 'Okta 2');
  const ac = await on.call('GET', '/api/auth/oidc/admin-config', { token: on.K.adminSess });
  assert.deepEqual({ licensed: ac.body.sso_licence.licensed, notice: ac.body.sso_licence.notice }, { licensed: true, notice: null });
  const s = await on.call('GET', '/api/scim/v2/Users', { token: on.K.scim });
  assert.equal(s.status, 200, s.text);
});
