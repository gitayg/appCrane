import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'child_process';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';
import { inflateRawSync } from 'zlib';
import net from 'net';
import crypto from 'crypto';
import { SignedXml } from 'xml-crypto';
import { selfSignedCert } from './fixtures/selfSignedCert.js';
import { precheckSamlResponse, MAX_SAML_XML_BYTES } from '../server/services/samlPrecheck.js';

// SAML response precheck (server/services/samlPrecheck.js). @node-saml/node-saml
// 5.2.0 only logs a warning, and still signs the user in, when the Response's
// Destination or a SubjectConfirmationData Recipient is not our ACS URL, or the
// signature uses SHA-1. The callback now refuses those, and also a DOCTYPE, an
// EncryptedAssertion (no decryption key is ever configured) and a second
// Assertion, before the library runs: /login?saml_error=failed, no session, and
// a login-failed audit row with reason response_refused. Each refused response
// is otherwise a correctly signed answer to this browser's own AuthnRequest, so
// it is the precheck, not some other check, that refuses it. Driven against the
// real server; one cookie jar per browser, no redirects followed.

const REPO = fileURLToPath(new URL('..', import.meta.url));
const ENCRYPTION_KEY = 'a'.repeat(64);
const CRANE_DOMAIN = 'app.example.com';
const BASE_URL = `https://${CRANE_DOMAIN}`;
const ACS = `${BASE_URL}/api/auth/saml/callback`;
const EMAIL = 'saml-user@example.com';
const SHA256 = { sig: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', digest: 'http://www.w3.org/2001/04/xmlenc#sha256' };
const SHA1 = { sig: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1', digest: 'http://www.w3.org/2000/09/xmldsig#sha1' };
let child, base, dataDir, keyPem, certPem, db, userId;

async function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

function signXml(xml, refXpath, afterXpath, alg) {
  const sig = new SignedXml({
    privateKey: keyPem, publicCert: certPem,
    signatureAlgorithm: alg.sig,
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
  });
  sig.addReference({
    xpath: refXpath,
    transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'],
    digestAlgorithm: alg.digest,
  });
  sig.computeSignature(xml, { location: { reference: afterXpath, action: 'after' } });
  return sig.getSignedXml();
}

function assertionXml(id, inResponseTo, recipient) {
  const iso = (ms) => new Date(Date.now() + ms).toISOString();
  const irt = ` InResponseTo="${inResponseTo}"`;
  return `<saml:Assertion ID="_a${id}" Version="2.0" IssueInstant="${iso(0)}">`
    + '<saml:Issuer>http://idp.example.com</saml:Issuer>'
    + `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${EMAIL}</saml:NameID>`
    + `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${iso(300000)}"${recipient === null ? '' : ` Recipient="${recipient}"`}${irt}/></saml:SubjectConfirmation></saml:Subject>`
    + `<saml:Conditions NotBefore="${iso(-60000)}" NotOnOrAfter="${iso(300000)}"><saml:AudienceRestriction><saml:Audience>${BASE_URL}/api/auth/saml/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions>`
    + `<saml:AuthnStatement AuthnInstant="${iso(0)}" SessionIndex="_s${id}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`
    + '</saml:Assertion>';
}

/**
 * A signed response (assertion and response both signed) to `inResponseTo`.
 * Options vary one thing each: destination (null leaves it out), recipient,
 * alg (both signatures), extra (raw XML after the assertion), doctype.
 */
function samlResponse(inResponseTo, { destination = ACS, recipient = ACS, alg = SHA256, extra = '', doctype = '' } = {}) {
  const id = crypto.randomBytes(8).toString('hex');
  const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r${id}" Version="2.0" IssueInstant="${new Date().toISOString()}"${destination === null ? '' : ` Destination="${destination}"`} InResponseTo="${inResponseTo}">`
    + '<saml:Issuer>http://idp.example.com</saml:Issuer>'
    + '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
    + assertionXml(id, inResponseTo, recipient)
    + extra
    + '</samlp:Response>';
  const assertionSigned = signXml(xml, "//*[local-name(.)='Assertion'][1]", "//*[local-name(.)='Assertion'][1]/*[local-name(.)='Issuer']", alg);
  const signed = signXml(assertionSigned, "/*[local-name(.)='Response']", "/*[local-name(.)='Response']/*[local-name(.)='Issuer']", alg);
  return Buffer.from(doctype + signed).toString('base64');
}

before(async () => {
  process.env.ENCRYPTION_KEY = ENCRYPTION_KEY;
  dataDir = mkdtempSync(join(tmpdir(), 'crane-saml-precheck-'));
  process.env.DATA_DIR = dataDir;
  process.env.LOG_LEVEL = 'error';
  const { encrypt } = await import('../server/services/encryption.js');
  ({ keyPem, certPem } = selfSignedCert({ cn: 'idp.example.test' }));
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, ['--import', './test/fixtures/licensed.mjs', 'server/index.js'], {
    cwd: REPO,
    env: {
      ...process.env, DATA_DIR: dataDir, PORT: String(port), HOST: '127.0.0.1',
      ENCRYPTION_KEY, CRANE_DOMAIN, LOG_LEVEL: 'error',
      APPCRANE_PR_POLL_DISABLED: '1', APPCRANE_GH_MCP_DISABLED: '1',
    },
    stdio: 'ignore',
  });
  for (let i = 0; i < 120; i++) {
    try { const r = await fetch(`${base}/api/info`); if (r.ok) break; } catch (_) { /* booting */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  const { initDb, getDb } = await import('../server/db.js');
  initDb();
  db = getDb();
  db.prepare("INSERT INTO users (name,email,role,api_key_hash,active) VALUES ('admin','admin@example.com','platform_admin','x',1)").run();
  userId = db.prepare("INSERT INTO users (name,email,role,active,kind,saml_name_id) VALUES ('Saml User',?,'user',1,'human',?)").run(EMAIL, EMAIL).lastInsertRowid;
  const set = db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)');
  set.run('saml_enabled', '1');
  set.run('saml_idp_sso_url', 'http://idp.example.com/sso');
  set.run('saml_idp_cert_enc', encrypt(certPem.trim()));
});

after(() => {
  try { child?.kill(); } catch (_) {}
  try { rmSync(dataDir, { recursive: true, force: true }); } catch (_) {}
});

function browser() {
  const jar = new Map();
  return {
    jar,
    fetch: async (path, init = {}) => {
      const cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
      const r = await fetch(`${base}${path}`, { redirect: 'manual', ...init, headers: { ...(init.headers || {}), ...(cookie && { Cookie: cookie }) } });
      for (const c of r.headers.getSetCookie()) {
        const [pair, ...attrs] = c.split(';');
        const eq = pair.indexOf('=');
        const gone = attrs.some((a) => /^\s*max-age=0\b/i.test(a) || /^\s*expires=thu, 01 jan 1970/i.test(a));
        if (gone) jar.delete(pair.slice(0, eq)); else jar.set(pair.slice(0, eq), pair.slice(eq + 1));
      }
      return r;
    },
  };
}
const sessions = () => db.prepare('SELECT COUNT(*) n FROM identity_sessions WHERE user_id = ?').get(userId).n;
const lastAuditId = () => db.prepare('SELECT COALESCE(MAX(id), 0) id FROM audit_log').get().id;
const failuresSince = (id) => db.prepare("SELECT detail FROM audit_log WHERE action = 'login-failed' AND id > ? ORDER BY id").all(id).map((r) => JSON.parse(r.detail));

/** /start in a fresh browser, then POST the response `build(requestId)` makes. */
async function signIn(build) {
  const b = browser();
  const r = await b.fetch(`/api/auth/saml/start?${new URLSearchParams({ redirect: '/launch' })}`);
  assert.equal(r.status, 302);
  const loc = new URL(r.headers.get('location'));
  const request = inflateRawSync(Buffer.from(loc.searchParams.get('SAMLRequest'), 'base64')).toString();
  const fields = { SAMLResponse: build(/ ID="([^"]+)"/.exec(request)[1]) };
  const relay = loc.searchParams.get('RelayState');
  if (relay) fields.RelayState = relay;
  const cb = await b.fetch('/api/auth/saml/callback', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields) });
  return { b, cb };
}

async function assertRefused(label, build, why) {
  const n0 = sessions();
  const a0 = lastAuditId();
  const { b, cb } = await signIn(build);
  assert.equal(cb.status, 302, `${label}: ${cb.status}`);
  const loc = new URL(cb.headers.get('location'));
  assert.equal(loc.pathname, '/login', label);
  assert.equal(loc.searchParams.get('saml_error'), 'failed', `${label}: ${loc}`);
  assert.equal(loc.searchParams.get('sso_code'), null, `${label}: a handoff code was issued`);
  assert.equal(b.jar.has('cc_token'), false, `${label}: a session cookie was set`);
  assert.equal(sessions(), n0, `${label}: a session was created`);
  const rows = failuresSince(a0);
  assert.equal(rows.length, 1, `${label}: audit rows ${JSON.stringify(rows)}`);
  assert.equal(rows[0].method, 'saml', label);
  assert.equal(rows[0].reason, 'response_refused', `${label}: ${JSON.stringify(rows[0])}`);
  assert.match(rows[0].message, why, label);
}

test('a valid signed response (SHA-256) still signs the user in', async () => {
  const n0 = sessions();
  const { b, cb } = await signIn((irt) => samlResponse(irt));
  assert.equal(cb.status, 302);
  const loc = new URL(cb.headers.get('location'));
  assert.equal(loc.searchParams.get('saml_error'), null, String(loc));
  assert.ok(loc.searchParams.get('sso_code'), 'no handoff code');
  assert.ok(b.jar.has('cc_token'), 'no session cookie');
  assert.equal(sessions(), n0 + 1);
});

test('a Destination other than the ACS URL is refused, and so is none', async () => {
  await assertRefused('wrong Destination', (irt) => samlResponse(irt, { destination: 'https://evil.example.com/api/auth/saml/callback' }), /Destination does not match/);
  await assertRefused('other path', (irt) => samlResponse(irt, { destination: `${BASE_URL}/api/auth/saml/callback/x` }), /Destination does not match/);
  await assertRefused('no Destination', (irt) => samlResponse(irt, { destination: null }), /Destination missing/);
});

test('a SubjectConfirmationData Recipient other than the ACS URL is refused, and so is none', async () => {
  await assertRefused('wrong Recipient', (irt) => samlResponse(irt, { recipient: 'https://sp.other.example/acs' }), /Recipient does not match/);
  await assertRefused('no Recipient', (irt) => samlResponse(irt, { recipient: null }), /Recipient missing/);
});

test('SHA-1 signatures and SHA-1 digests are refused', async () => {
  await assertRefused('rsa-sha1 + sha1', (irt) => samlResponse(irt, { alg: SHA1 }), /signature algorithm not allowed: .*rsa-sha1/);
  await assertRefused('rsa-sha256 + sha1 digest', (irt) => samlResponse(irt, { alg: { sig: SHA256.sig, digest: SHA1.digest } }), /digest algorithm not allowed: .*#sha1/);
});

test('an EncryptedAssertion is refused (no decryption key is configured)', async () => {
  const enc = '<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>';
  await assertRefused('EncryptedAssertion', (irt) => samlResponse(irt, { extra: enc }), /encrypted assertions are not supported/);
});

test('a Response with more than one Assertion is refused', async () => {
  await assertRefused('two assertions', (irt) => samlResponse(irt, { extra: assertionXml('second', irt, ACS) }), /more than one Assertion/);
});

test('any DOCTYPE is refused, whatever its content', async () => {
  await assertRefused('empty DOCTYPE', (irt) => samlResponse(irt, { doctype: '<!DOCTYPE Response>' }), /DOCTYPE present/);
  await assertRefused('external entity', (irt) => samlResponse(irt, { doctype: '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>' }), /DOCTYPE present/);
  await assertRefused('lower case', (irt) => samlResponse(irt, { doctype: '<!doctype Response>' }), /DOCTYPE present/);
});

test('precheck: oversized, malformed and non-Response input is refused without reaching the library', () => {
  const b64 = (s) => Buffer.from(s).toString('base64');
  const refusedWith = (input, re) => assert.throws(() => precheckSamlResponse(input, ACS), (e) => re.test(e.message) && e.popupCode === 'failed' && e.auditReason === 'response_refused');
  const ok = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="${ACS}"/>`;
  assert.doesNotThrow(() => precheckSamlResponse(b64(ok), ACS));
  refusedWith(b64(ok.replace('/>', '>') + ' '.repeat(MAX_SAML_XML_BYTES) + '</samlp:Response>'), /too large/);
  refusedWith(b64(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="${ACS}"><a></samlp:Response>`), /not well-formed/);
  refusedWith(b64(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="${ACS}" a="1" a="2"/>`), /not well-formed/);
  refusedWith(b64('<Response Destination="x"/>'), /not a SAML 2.0 Response/);
  refusedWith(b64('<!ENTITY x "y"><r/>'), /entity declaration/);
  // A missing or non-string field is the library's to reject.
  assert.doesNotThrow(() => precheckSamlResponse(undefined, ACS));
  assert.doesNotThrow(() => precheckSamlResponse(['a'], ACS));
});
