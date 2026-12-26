import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import express from 'express';

// v2.203.0. The customer's own name, logo and colour (services/branding.js,
// routes/branding.js, the mail layout and the error page). Licensed.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-brand-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'silent';
const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const pro = await import('../server/pro/index.js');
const B = await import('../server/services/branding.js');
const { renderBrandedEmail } = await import('../server/services/mail/brandedLayout.js');
const { errorHandler, setErrorPageBrand } = await import('../server/utils/errors.js');
const routes = (await import('../server/routes/branding.js')).default;
const { ownedSettingRoute } = await import('../server/services/settingsOwnedKeys.js');
setErrorPageBrand(B.errorPageBrand);

const addUser = (name, role) => { const key = generateApiKey('dhk_user'); db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)); return key; };
const admin = addUser('root', 'platform_admin');
const user = addUser('usr', 'user');

function png(w = 2, h = 2) {
  const chunk = (t, d) => { const b = Buffer.alloc(12 + d.length); b.writeUInt32BE(d.length, 0); b.write(t, 4, 'latin1'); d.copy(b, 8); return b; };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(Buffer.alloc(16))), chunk('IEND', Buffer.alloc(0))]);
}
const LOGO = png().toString('base64');

const api = express();
api.use(express.json({ limit: '10mb' }));
api.use('/api/branding', routes);
api.get('/boom', () => { const e = new Error('no'); e.status = 401; throw e; });
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { pro._setLicensedForTests(null); server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });
const req = (key, method, path, body) => fetch(BASE + path, { method, headers: { 'Content-Type': 'application/json', ...(key && { 'X-API-Key': key }) }, ...(body && { body: JSON.stringify(body) }) });

beforeEach(() => { pro._setLicensedForTests(true); db.prepare("DELETE FROM settings WHERE key = 'platform_branding'").run(); });

test('a platform admin sets it and anyone can read it, the sign-in page included', async () => {
  assert.deepEqual(await (await req(null, 'GET', '/api/branding')).json(), { name: null, accent: null, logo_url: null });
  const r = await req(admin, 'PUT', '/api/branding', { name: '  Acme   Apps ', color: '#0B5FFF', logo: `data:image/png;base64,${LOGO}` });
  assert.equal(r.status, 200);
  const pub = await (await req(null, 'GET', '/api/branding')).json();
  assert.equal(pub.name, 'Acme Apps');
  assert.match(pub.accent.light, /^#[0-9a-f]{6}$/);
  const logo = await req(null, 'GET', pub.logo_url);
  assert.equal(logo.headers.get('content-type'), 'image/png');
  assert.equal(logo.headers.get('x-content-type-options'), 'nosniff');
  assert.match(logo.headers.get('content-security-policy'), /sandbox/);
  assert.equal(Buffer.from(await logo.arrayBuffer()).toString('base64'), LOGO);
  await req(admin, 'PUT', '/api/branding', { logo: null });
  const after = await (await req(null, 'GET', '/api/branding')).json();
  assert.equal(after.logo_url, null);
  assert.equal(after.name, 'Acme Apps', 'a key that is not sent stays');
  assert.equal((await req(null, 'GET', '/api/branding/logo')).status, 404);
});

test('only a platform admin sets it or reads the saved values', async () => {
  for (const k of [user, null]) {
    const want = k ? 403 : 401;
    assert.equal((await req(k, 'PUT', '/api/branding', { name: 'x' })).status, want);
    assert.equal((await req(k, 'GET', '/api/branding/admin')).status, want);
  }
  assert.equal(ownedSettingRoute('platform_branding'), 'PUT /api/branding');
});

test('without a licence nothing applies and nothing can be set; saved values stay and can be cleared', async () => {
  B.saveBranding({ name: 'Acme', color: '#0b5fff', logo: LOGO });
  pro._setLicensedForTests(false);
  assert.deepEqual(await (await req(null, 'GET', '/api/branding')).json(), { name: null, accent: null, logo_url: null });
  assert.equal((await req(null, 'GET', '/api/branding/logo')).status, 404);
  const set = await req(admin, 'PUT', '/api/branding', { name: 'Other' });
  assert.equal(set.status, 402);
  assert.equal((await set.json()).error.code, 'PRO_REQUIRED');
  const v = await (await req(admin, 'GET', '/api/branding/admin')).json();
  assert.equal(v.licensed, false);
  assert.equal(v.name, 'Acme');
  assert.equal((await req(admin, 'PUT', '/api/branding', { name: 'Acme' })).status, 200, 're-sending the saved value is no change');
  assert.equal((await req(admin, 'PUT', '/api/branding', { name: null })).status, 200, 'clearing needs no licence');
  pro._setLicensedForTests(true);
  assert.equal(B.activeBranding().name, null);
  assert.equal(B.activeBranding().color, '#0b5fff');
});

test('only PNG and JPEG bytes are a logo, within the size limits', async () => {
  const b64 = (s) => Buffer.from(s).toString('base64');
  for (const logo of [
    b64('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'),
    `data:image/png;base64,${b64('<html><script>alert(1)</script></html> padding padding padding')}`,
    'not base64 !!', b64('x'), png(2001, 10).toString('base64'), png(0, 10).toString('base64'),
    Buffer.concat([png(), Buffer.alloc(B.MAX_LOGO_BYTES)]).toString('base64'), 5,
  ]) assert.equal((await req(admin, 'PUT', '/api/branding', { logo })).status, 400, String(logo).slice(0, 40));
  const jpeg = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 4, 1, 1, 0xff, 0xc0, 0, 11, 8, 0, 30, 0, 40, 1, 0, 0, 0]), Buffer.alloc(8)]);
  assert.deepEqual(B.imageInfo(jpeg), { type: 'image/jpeg', height: 30, width: 40 });
});

test('names and colours that could break out of a page or fool a reader are refused', () => {
  for (const name of ['<b>x', 'a\u202Eb', 'a\u200Bb', 'x'.repeat(41), 7]) assert.throws(() => B.checkBrandName(name), /name/);
  for (const color of ['red', '#fff', '#12345g', '#123456;}', 5]) assert.throws(() => B.checkColor(color), /color/);
  db.prepare("INSERT INTO settings (key, value) VALUES ('platform_branding', ?)").run(JSON.stringify({ name: '<script>', color: 'x;}', logo: { type: 'text/html', data: 'PGI+' } }));
  assert.deepEqual(B.savedBranding(), { name: null, color: null, logo: null }, 'a row written another way is checked on read');
});

test('any colour stays readable in both themes', () => {
  const steps = [0, 51, 102, 153, 204, 255].map((n) => n.toString(16).padStart(2, '0'));
  for (const r of steps) for (const g of steps) for (const b of steps) {
    const { light, dark } = B.accentFor(`#${r}${g}${b}`);
    assert.ok(B.contrast(light, '#ffffff') >= 4.5, `light ${r}${g}${b}`);
    assert.ok(B.contrast(dark, '#ffffff') >= 3.6 && B.contrast(dark, '#1a1d27') >= 3.6, `dark #${r}${g}${b} -> ${dark}`);
  }
});

test('e-mails and the error page carry the name and colour, and AppCrane\'s own look without them', async () => {
  const mail = () => renderBrandedEmail({ intro: 'x', cta: { label: 'Go', url: 'https://x.test' }, footer: 'f' });
  const page = async () => (await fetch(`${BASE}/boom`, { headers: { accept: 'text/html' } })).text();
  assert.match(mail(), />App<\/span>.*>Crane<\/span>/);
  assert.match(mail(), /#3b82f6/);
  assert.match(await page(), /App<span>Crane/);
  B.saveBranding({ name: 'Smith & Sons', color: '#0a7d32' });
  assert.match(mail(), />Smith &amp; Sons<\/span>/);
  assert.ok(!mail().includes('>Crane<') && mail().includes(B.accentFor('#0a7d32').light));
  const p = await page();
  assert.match(p, /<h1>Smith &amp; Sons<\/h1>/);
  assert.ok(!p.includes('AppCrane'));
});

test('the sign-in page can reach it: open before setup and never sent to an app', () => {
  const src = readFileSync(new URL('../server/index.js', import.meta.url), 'utf8');
  assert.match(src.match(/const PUBLIC_PATHS = .*/)[0], /'\/api\/branding'/);
  assert.match(src.match(/const APPCRANE_PASSTHROUGH = .*/)[0], /'\/api\/branding'/);
});
