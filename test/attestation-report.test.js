import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import net from 'node:net';
import tls from 'node:tls';
import express from 'express';
import { selfSignedCert } from './fixtures/selfSignedCert.js';
import { proInstalled } from './pro-overlay.js';

// Attestation report (services/attestation/*, routes/attestation.js): every
// section on a seeded database with a fixed `now`, the signature (verifies,
// fails on one changed byte), platform-admin-only access, the forbidden
// wording, and the live TLS group check against local servers.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-attestation-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.CRANE_DOMAIN;
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { buildReport } = await import('../server/services/attestation/report.js');
const { verifyReport, canonicalJson } = await import('../server/services/attestation/sign.js');
const { renderReportHtml } = await import('../server/services/attestation/render.js');
const { FORBIDDEN_WORDS } = await import('../server/services/attestation/wording.js');
const { REFS, SOC2_IDS } = await import('../server/services/attestation/controlRefs.js');
const { probeTlsGroup, publicEndpoint, GROUP } = await import('../server/services/attestation/tlsProbe.js');
const { ownershipSummary } = await import('../server/services/ownership/report.js');
initDb();
const db = getDb();

const NOW = new Date('2026-11-30T12:00:00Z');

function mkUser(name, role = 'user', kind = 'human', createdAt = null) {
  const key = generateApiKey(role === 'platform_admin' ? 'dhk_admin' : 'dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,?)')
    .run(name, `${name}@t.test`, role, hashApiKey(key), kind).lastInsertRowid);
  if (createdAt) db.prepare('UPDATE users SET created_at = ?, last_login_at = NULL WHERE id = ?').run(createdAt, id);
  else db.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?").run(id);
  return { id, key, name };
}
const admin = mkUser('admin', 'platform_admin');
const admin2 = mkUser('admin2', 'platform_admin', 'human', '2020-01-01 00:00:00'); // stale, no two-factor
mkUser('botadmin', 'platform_admin', 'agent');
const owner = mkUser('owner');
const plain = mkUser('plain');
const agent = mkUser('bot', 'user', 'agent');
db.prepare("INSERT INTO user_mfa (user_id, enabled_at) VALUES (?, '2026-01-01 00:00:00')").run(admin.id);

const set = (k, v) => db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`).run(k, v);
// identity: OIDC configured but "Require SSO" off; two-factor off
set('oidc_enabled', '1'); set('oidc_discovery_url', 'https://idp.t.test/.well-known/openid-configuration'); set('oidc_client_id', 'c');
set('auth_sso_only', 'false');
set('auth_mfa_required', 'off');
set('session_admin_idle_minutes', '15');
set('api_key_max_age_days', '30');
// change control
set('classification_policy', JSON.stringify({ release_check_mode: 'warn' }));
set('step_up_window_minutes', '5');
// audit
set('event_retention_warning_days', '120');
// supply chain
set('image_trust_mode', 'enforce');

let slot = 900;
const mkApp = (slug) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug.toUpperCase(), slug, slot++).lastInsertRowid);
const a1 = mkApp('att-a');
const a2 = mkApp('att-b');
const a3 = mkApp('att-c');
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(a1, owner.id);
db.prepare("INSERT INTO app_intake (app_id, data_classification, status, submitted_at) VALUES (?, 'restricted', 'approved', '2026-01-01 00:00:00')").run(a2);
db.prepare("INSERT INTO app_intake (app_id, data_classification, status, submitted_at) VALUES (?, 'confidential', 'approved', '2026-01-01 00:00:00')").run(a3);
db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(a3);
db.prepare("INSERT INTO promotion_requests (app_id, status, sandbox_deployment_id, sandbox_version, requested_by, created_at, expires_at) VALUES (?, 'pending', 1, '1.0.0', ?, '2026-11-29 00:00:00', '2026-12-06 00:00:00')").run(a3, owner.id);
db.prepare("INSERT INTO audit_chain_verifications (ran_at, ok, checked) VALUES ('2026-11-30 06:00:00', 1, 42)").run();
db.prepare("INSERT INTO siem_sinks (name, type, enabled) VALUES ('s1', 'syslog', 1)").run();
db.prepare("INSERT INTO siem_sinks (name, type, enabled) VALUES ('s2', 'https', 0)").run();
db.prepare("INSERT INTO app_container_runtime (app_id, runtime) VALUES (?, 'runc')").run(a2);
db.prepare('INSERT INTO app_egress (app_id, enforced) VALUES (?, 1)').run(a1);
const dep = db.prepare("INSERT INTO deployments (app_id, env, status, version, log, started_at) VALUES (?, 'production', 'live', '1.0.0', 'Deploying', '2026-11-01 00:00:00')");
const d1 = Number(dep.run(a1).lastInsertRowid);
dep.run(a2);
db.prepare("INSERT INTO deploy_attestations (deployment_id, app_id, env, image_ref, status) VALUES (?, ?, 'production', 'img', 'signed')").run(d1, a1);
db.prepare("INSERT INTO vuln_alerts (app_id, ecosystem, package, advisory_id, alerted_at) VALUES (?, 'npm', 'lodash', 'GHSA-1', '2026-11-20 00:00:00')").run(a2);

// Crypto as measured on a FIPS host with AppCrane's provider build loaded.
const FIPS_DEPS = {
  env: { APPCRANE_FIPS: 'require' },
  installId: () => 'test-install',
  crypto: {
    getFips: () => 1,
    check: () => ({ ok: true, md5Available: false, checks: [{ name: 'sha256', ok: true, detail: 'ok' }] }),
    kernel: () => ({ state: 'enabled', detail: '/proc/sys/crypto/fips_enabled is 1' }),
    sharedOpenssl: false,
    provider: () => ({ loadedFrom: '/opt/appcrane/fips/3.5.9/lib/ossl-modules/fips.so', bundled: true, version: '3.5.9', cmvpCertificate: '5586', buildinfoMismatch: false, pinnedVersion: '3.5.9', pinnedCertificate: '5586', outdated: false }),
    shortKeys: () => ({ count: 0, items: [] }),
  },
  caddy: async () => ({ id: 'caddy', found: true, running: true, binary: '/usr/bin/caddy', goVersion: 'go1.26.0', version: 'v2.11.9', module: 'v1.0.0', cert: 'CMVP #5247', validated: true, fips: 'on', ok: true, detail: 'Go Cryptographic Module v1.0.0 (CMVP #5247), fips140=on' }),
};

const report = await buildReport(db, { now: NOW, deps: FIPS_DEPS });
const byId = Object.fromEntries(report.sections.flatMap((s) => s.items).map((i) => [i.id, i]));

test('cryptography: FIPS mode, provider with its CMVP number from BUILDINFO, self-check, Caddy, and no endpoint without CRANE_DOMAIN', () => {
  assert.equal(byId['crypto.fips_setting'].value, 'require');
  assert.equal(byId['crypto.fips_setting'].status, 'ok');
  assert.equal(byId['crypto.fips_active'].status, 'ok');
  assert.match(byId['crypto.node_provider'].value, /OpenSSL FIPS Provider 3\.5\.9 \(CMVP #5586\)/);
  assert.match(byId['crypto.node_provider'].detail, /BUILDINFO, which records CMVP certificate #5586/);
  assert.equal(byId['crypto.self_check'].status, 'ok');
  assert.equal(byId['crypto.host_kernel_flag'].status, 'ok');
  assert.equal(byId['crypto.caddy'].status, 'ok');
  assert.match(byId['crypto.caddy'].value, /GOFIPS140=v1\.0\.0; fips140=on/);
  assert.equal(byId['crypto.tls_pq'].status, 'not_measured');
  assert.match(byId['crypto.tls_pq'].detail, /CRANE_DOMAIN is not set/);
});

test('cryptography: a provider that is not AppCrane\'s build gets no CMVP number, and FIPS off with no provider is information', async () => {
  const r = await buildReport(db, { now: NOW, deps: { ...FIPS_DEPS, env: {}, crypto: { ...FIPS_DEPS.crypto, getFips: () => 0, provider: () => ({ loadedFrom: null, bundled: false, pinnedVersion: '3.5.9', pinnedCertificate: '5586' }) } } });
  const c = Object.fromEntries(r.sections[0].items.map((i) => [i.id, i]));
  assert.equal(c['crypto.fips_setting'].value, 'off');
  assert.equal(c['crypto.fips_active'].status, 'info');
  assert.doesNotMatch(c['crypto.node_provider'].value, /CMVP/);
  assert.doesNotMatch(c['crypto.node_provider'].detail, /records CMVP/);
  assert.equal(c['crypto.caddy'].status, 'ok');

  // FIPS active with someone else's fips.so: the certificate is said to be unknown, never assumed.
  const other = await buildReport(db, { now: NOW, deps: { ...FIPS_DEPS, crypto: { ...FIPS_DEPS.crypto, provider: () => ({ loadedFrom: '/usr/lib/ossl-modules/fips.so', bundled: false, version: null, cmvpCertificate: null, pinnedVersion: '3.5.9', pinnedCertificate: '5586' }) } } });
  const p = other.sections[0].items.find((i) => i.id === 'crypto.node_provider');
  assert.match(p.value, /not AppCrane's build, so its version is not known here/);
  assert.match(p.detail, /The CMVP certificate of the loaded provider is not known here/);
  assert.doesNotMatch(p.detail, /records CMVP/);
});

test('identity and access', () => {
  assert.equal(byId['identity.sso_provider'].status, 'ok');
  assert.equal(byId['identity.sso_required'].value, 'off');
  assert.equal(byId['identity.sso_required'].status, 'attention');
  assert.equal(byId['identity.mfa_required'].value, 'off');
  assert.equal(byId['identity.mfa_required'].status, 'attention');
  assert.equal(byId['identity.admin_mfa'].value, '1 of 2');
  assert.equal(byId['identity.admin_mfa'].status, 'attention');
  assert.equal(byId['identity.platform_admins'].value, '2 people, 1 agents');
  assert.match(byId['identity.session_policy'].value, /admins 8 h absolute, 15 min idle/);
  assert.equal(byId['identity.api_key_expiry'].value, '30 days');
  assert.equal(byId['identity.stale_accounts'].value, '1 people with no sign-in for 90 days; automatic deactivation off');
  assert.equal(byId['identity.stale_accounts'].status, 'attention');
});

test('change control', () => {
  assert.equal(byId['change.release_check'].value, 'warn');
  assert.equal(byId['change.release_check'].status, 'attention');
  assert.match(byId['change.step_up'].value, /^5 min window; required to reveal a production secret/);
  assert.equal(byId['change.dual_approval'].value, 'on for 1 of 3 apps');
  assert.equal(byId['change.dual_approval'].status, 'attention'); // att-b is restricted without it
  assert.equal(byId['change.open_promotions'].value, '1');
});

test('audit', () => {
  assert.equal(byId['audit.chain'].status, 'ok');
  assert.match(byId['audit.chain'].value, /^verified at 2026-11-30T06:00:00\.000Z \(42 entries checked\)/);
  if (proInstalled('audit_streams')) {
    assert.equal(byId['audit.siem_sinks'].value, '1 enabled of 2');
    assert.equal(byId['audit.siem_sinks'].status, 'ok');
    assert.equal(byId['audit.app_streams'].value, '0 enabled of 0');
  } else {
    // Without AppCrane Pro an enabled sink sends nothing: never reported as ok.
    assert.equal(byId['audit.siem_sinks'].value, 'nothing delivered (Requires AppCrane Pro); 1 enabled of 2 configured');
    assert.equal(byId['audit.siem_sinks'].status, 'attention');
    assert.equal(byId['audit.app_streams'].value, 'nothing delivered (Requires AppCrane Pro); 0 enabled of 0 configured');
    assert.equal(byId['audit.app_streams'].status, 'info');
  }
  assert.equal(byId['audit.event_retention'].value, 'info 30 days, warning 120 days, critical 365 days');
});

test('isolation', () => {
  if (proInstalled('gvisor')) {
    assert.equal(byId['isolation.gvisor_default'].value, 'gVisor (runsc), built-in default');
    assert.equal(byId['isolation.gvisor_apps'].value, '2 of 3');
  } else {
    // Without AppCrane Pro nothing runs under gVisor, whatever the built-in default was.
    assert.equal(byId['isolation.gvisor_default'].value, 'runc (gVisor: Requires AppCrane Pro)');
    assert.equal(byId['isolation.gvisor_default'].status, 'attention');
    assert.equal(byId['isolation.gvisor_apps'].value, '0 of 3');
  }
  assert.equal(byId['isolation.gvisor_apps'].status, 'attention');
  if (proInstalled('egress')) {
    assert.equal(byId['isolation.egress_mode'].value, 'open');
    assert.equal(byId['isolation.egress_apps'].value, '1 of 3');
  } else {
    // att-a has enforcement on: without the proxy it is refused at start, not restricted.
    assert.equal(byId['isolation.egress_mode'].value, 'open (egress control: Requires AppCrane Pro)');
    assert.equal(byId['isolation.egress_apps'].value, '0 of 3');
    assert.equal(byId['isolation.egress_apps'].status, 'attention');
    assert.match(byId['isolation.egress_apps'].detail, /1 app\(s\) have egress enforcement on and are refused at start/);
  }
});

test('isolation without AppCrane Pro: egress_mode enforced is not reported as restricting anything', { skip: proInstalled('egress') }, async () => {
  set('egress_mode', 'enforced');
  try {
    const r = await buildReport(db, { now: NOW, deps: FIPS_DEPS });
    const i = Object.fromEntries(r.sections.flatMap((x) => x.items).map((x) => [x.id, x]));
    assert.equal(i['isolation.egress_mode'].status, 'attention');
    assert.match(i['isolation.egress_mode'].detail, /refused at start, not restricted/);
    assert.equal(i['isolation.egress_apps'].value, '0 of 3');
  } finally {
    db.prepare("DELETE FROM settings WHERE key = 'egress_mode'").run();
  }
});

test('supply chain', () => {
  assert.equal(byId['supply.image_trust_mode'].value, 'enforce');
  assert.equal(byId['supply.image_trust_mode'].status, 'ok');
  assert.equal(byId['supply.unsigned_live'].value, '1 of 2');
  assert.equal(byId['supply.unsigned_live'].status, 'attention');
  assert.equal(byId['supply.open_advisories'].value, '1 across 1 app(s)');
  assert.match(byId['supply.open_advisories'].detail, /Oldest open for 10 days/);
});

test('ownership matches ownershipSummary; customer items are listed and not measured', () => {
  const s = ownershipSummary(db, { now: NOW });
  assert.equal(byId['ownership.owned'].value, `${s.owned} of ${s.apps}`);
  assert.equal(byId['ownership.orphaned'].value, String(s.orphaned));
  assert.equal(byId['ownership.dormant'].value, String(s.dormant));
  assert.equal(byId['ownership.single_owner'].value, String(s.single_owner));
  const cust = report.sections.find((x) => x.id === 'customer').items;
  assert.deepEqual(cust.map((i) => i.id), ['customer.host_os_fips', 'customer.entropy', 'customer.network', 'customer.idp', 'customer.backup_storage', 'customer.policies_hr']);
  for (const i of cust) {
    assert.equal(i.status, 'not_measured');
    assert.match(i.detail, /^Customer responsibility, not measured\./);
  }
});

test('report shape: every item carries control references, every reference is used, SOC 2 ids come from the evidence pack list or the named extras', () => {
  assert.equal(report.generated_at, NOW.toISOString());
  assert.equal(report.statement, `This install's configuration as measured at ${NOW.toISOString()}.`);
  assert.equal(report.install_id, 'test-install');
  assert.match(report.appcrane_version, /^\d+\.\d+\.\d+$/);
  const items = report.sections.flatMap((s) => s.items);
  assert.equal(report.summary.total, items.length);
  assert.equal(report.summary.ok + report.summary.attention + report.summary.info + report.summary.not_measured, items.length);
  assert.deepEqual(new Set(items.map((i) => i.id)), new Set(Object.keys(REFS)));
  for (const i of items) {
    assert.ok(i.controls.soc2.length && i.controls.iso27001.length && i.controls.nist171.length, i.id);
    for (const id of i.controls.soc2) assert.ok(SOC2_IDS.includes(id), `${i.id}: ${id}`);
    for (const id of i.controls.iso27001) assert.match(id, /^A\.[5-8]\.\d+$/, i.id);
    for (const id of i.controls.nist171) assert.match(id, /^3\.\d+\.\d+$/, i.id);
  }
});

test('the signature verifies, and fails when one byte of the report or the signature changes', () => {
  const ok = verifyReport(JSON.parse(JSON.stringify(report)));
  assert.equal(ok.ok, true, ok.errors.join('; '));
  assert.equal(report.signature.algorithm, 'HMAC-SHA256');

  const tampered = JSON.parse(JSON.stringify(report));
  const it = tampered.sections[1].items[0];
  it.value = it.value.replace(/.$/, (c) => (c === 'x' ? 'y' : 'x'));
  const bad = verifyReport(tampered);
  assert.equal(bad.ok, false);
  assert.equal(bad.signature_ok, false);
  assert.equal(bad.digest_ok, false);

  const badSig = JSON.parse(JSON.stringify(report));
  badSig.signature.value = badSig.signature.value.replace(/^./, (c) => (c === '0' ? '1' : '0'));
  assert.equal(verifyReport(badSig).signature_ok, false);

  // Key order does not matter: the canonical form sorts keys.
  const reordered = Object.fromEntries(Object.entries(report).reverse());
  assert.equal(verifyReport(reordered).ok, true);
  assert.equal(canonicalJson({ b: 1, a: [{ d: 2, c: 3 }] }), '{"a":[{"c":3,"d":2}],"b":1}');

  assert.equal(verifyReport({ kind: 'appcrane-evidence-pack' }).ok, false);
  assert.equal(verifyReport(null).ok, false);
});

test('wording: the forbidden list is pinned, and neither the JSON nor the printable HTML uses any of it', () => {
  assert.deepEqual([...FORBIDDEN_WORDS], ['compliant', 'compliance', 'certified', 'certifies', 'attested by', 'attests', 'guarantee']);
  const html = renderReportHtml(report).toLowerCase();
  const json = JSON.stringify(report).toLowerCase();
  for (const w of FORBIDDEN_WORDS) {
    assert.ok(!html.includes(w), `HTML contains "${w}"`);
    assert.ok(!json.includes(w), `JSON contains "${w}"`);
  }
});

test('the printable HTML is self-contained: no script, no external asset, print rules, every section and the signature', () => {
  const html = renderReportHtml(report);
  assert.doesNotMatch(html, /<script/i);
  assert.doesNotMatch(html, /<link/i);
  assert.doesNotMatch(html, /(src|href)\s*=\s*["']?(https?:)?\/\//i);
  assert.doesNotMatch(html, /url\(/i);
  assert.match(html, /@media print/);
  assert.match(html, /This install&#39;s configuration as measured at 2026-11-30T12:00:00\.000Z\./);
  for (const s of report.sections) assert.ok(html.includes(s.title), s.title);
  assert.ok(html.includes(report.signature.value));
  // A value is escaped, never markup.
  const x = renderReportHtml({ ...report, sections: [{ id: 'x', title: '<b>t</b>', items: [{ ...report.sections[0].items[0], value: '<img src=x onerror=alert(1)>' }] }] });
  assert.ok(!x.includes('<img src=x'));
  assert.ok(x.includes('&lt;img src=x onerror=alert(1)&gt;'));
});

// ── TLS group check ──

const CERT = selfSignedCert({ cn: 'localhost', ips: ['127.0.0.1'] });
async function tlsServer(ecdhCurve) {
  const srv = tls.createServer({ key: CERT.keyPem, cert: CERT.certPem, ecdhCurve }, (s) => { s.on('error', () => {}); s.end(); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return srv;
}

test('TLS: a local server that offers X25519MLKEM768 negotiates it, and Node names the group', async () => {
  const srv = await tlsServer(`${GROUP}:X25519:P-256`);
  try {
    const r = await probeTlsGroup({ host: '127.0.0.1', port: srv.address().port });
    console.log(`[attestation] local TLS probe: ${JSON.stringify({ outcome: r.outcome, group: r.group, group_type: r.group_type, protocol: r.protocol, cipher: r.cipher })}`);
    assert.equal(r.outcome, 'negotiated');
    assert.equal(r.group, 'X25519MLKEM768');
    assert.equal(r.group_type, 'TLSGroup');
    assert.equal(r.protocol, 'TLSv1.3');
    assert.equal(r.authorized, false); // self-signed: reported, not required
  } finally { srv.close(); }
});

test('TLS: a server without the group refuses; a closed port and a silent server are unreachable; nothing throws', async () => {
  const p256 = await tlsServer('P-256');
  try {
    const r = await probeTlsGroup({ host: '127.0.0.1', port: p256.address().port });
    assert.equal(r.outcome, 'refused', r.error);
  } finally { p256.close(); }

  const closed = net.createServer();
  await new Promise((r) => closed.listen(0, '127.0.0.1', r));
  const port = closed.address().port;
  await new Promise((r) => closed.close(r));
  assert.equal((await probeTlsGroup({ host: '127.0.0.1', port })).outcome, 'unreachable');

  const silent = net.createServer(() => {});
  await new Promise((r) => silent.listen(0, '127.0.0.1', r));
  try {
    const t0 = Date.now();
    const r = await probeTlsGroup({ host: '127.0.0.1', port: silent.address().port, timeoutMs: 300 });
    assert.equal(r.outcome, 'unreachable');
    assert.match(r.error, /within 300 ms/);
    assert.ok(Date.now() - t0 < 2000);
  } finally { silent.closeAllConnections?.(); silent.close(); }
});

test('TLS: the endpoint comes from CRANE_DOMAIN; none or a local one is not measured, an unreachable one is not measured with the reason', async () => {
  assert.equal(publicEndpoint({}).endpoint, null);
  assert.match(publicEndpoint({ CRANE_DOMAIN: 'localhost:5001' }).reason, /local address/);
  assert.match(publicEndpoint({ CRANE_DOMAIN: '127.0.0.1' }).reason, /local address/);
  assert.deepEqual(publicEndpoint({ CRANE_DOMAIN: 'https://crane.t.test/' }).endpoint, { host: 'crane.t.test', port: 443, servername: 'crane.t.test' });

  const srv = await tlsServer(GROUP);
  try {
    const port = srv.address().port;
    const viaLocal = (ep) => probeTlsGroup({ host: '127.0.0.1', port, servername: ep.servername });
    const r = await buildReport(db, { now: NOW, deps: { ...FIPS_DEPS, env: { ...FIPS_DEPS.env, CRANE_DOMAIN: 'crane.t.test' }, probe: viaLocal } });
    const t = r.sections[0].items.find((i) => i.id === 'crypto.tls_pq');
    assert.equal(t.status, 'ok');
    assert.match(t.value, /negotiated group X25519MLKEM768; TLSv1\.3/);
    assert.match(t.detail, /"name":"X25519MLKEM768"/);

    const down = await buildReport(db, { now: NOW, deps: { ...FIPS_DEPS, env: { CRANE_DOMAIN: 'crane.t.test' }, probe: () => probeTlsGroup({ host: '127.0.0.1', port: 1, timeoutMs: 500 }) } });
    const d = down.sections[0].items.find((i) => i.id === 'crypto.tls_pq');
    assert.equal(d.status, 'not_measured');
    assert.match(d.detail, /^127\.0\.0\.1:1: /);
  } finally { srv.close(); }
});

// ── routes ──

const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/attestation.js')).default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); });
const call = (path, who, init = {}) => fetch(`${BASE}${path}`, { ...init, headers: { ...(who ? { 'X-API-Key': who.key } : {}), ...(init.headers || {}) } });

test('platform admin only: app owner, plain user and agent key get 403, no key 401', async () => {
  const post = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(report) };
  for (const [path, init] of [['/api/attestation/report', {}], ['/api/attestation/report.html', {}], ['/api/attestation/verify', post]]) {
    assert.equal((await call(path, owner, init)).status, 403, `${path} owner`);
    assert.equal((await call(path, plain, init)).status, 403, `${path} plain`);
    assert.equal((await call(path, agent, init)).status, 403, `${path} agent`);
    assert.equal((await call(path, null, init)).status, 401, `${path} anonymous`);
  }
});

test('routes: the JSON verifies through POST /verify, a changed copy does not, the HTML is served with a strict CSP, and each is audited', async () => {
  const before = db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'attestation-report'").get().n;
  const r = await call('/api/attestation/report?download=1', admin);
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-disposition'), /attachment; filename="attestation-report-\d{4}-\d{2}-\d{2}\.json"/);
  const body = await r.json();
  const v = await (await call('/api/attestation/verify', admin, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })).json();
  assert.equal(v.ok, true, v.errors?.join('; '));
  body.summary.ok += 1;
  const v2 = await (await call('/api/attestation/verify', admin, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })).json();
  assert.equal(v2.ok, false);

  const h = await call('/api/attestation/report.html', admin);
  assert.equal(h.status, 200);
  assert.match(h.headers.get('content-type'), /^text\/html/);
  assert.match(h.headers.get('content-security-policy'), /default-src 'none'/);
  assert.match(await h.text(), /<h1>Attestation report<\/h1>/);

  const rows = db.prepare("SELECT detail FROM audit_log WHERE action = 'attestation-report' ORDER BY id").all().slice(before);
  assert.deepEqual(rows.map((x) => JSON.parse(x.detail).format), ['json', 'html']);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'attestation-report-verify'").get().n, 2);
});
