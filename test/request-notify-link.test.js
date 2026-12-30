import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The new-request and platform-request e-mails link straight to the request's
// own page (/requests/<id>, studio-web RequestDetail) when the platform has a
// public address (CRANE_DOMAIN, or BASE_URL), and keep the old sentence with
// no link when it has none. Read off the real email_queue.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-reqlink-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.CRANE_DOMAIN;
delete process.env.BASE_URL;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { notifyAppAdminsOfNewRequest, notifyPlatformAdminsOfPlatformRequest } = await import('../server/services/requestNotify.js');
after(() => { try { rmSync(ROOT, { recursive: true, force: true }); } catch (_) {} });

const owner = db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES ('Owen','owen@example.com','user',1,'human')").run().lastInsertRowid;
db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES ('Ada','ada@example.com','platform_admin',1,'human')").run();
const appId = db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES ('Linky','linky',801,'managed')").run().lastInsertRowid;
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, owner);

const request = (slug) => Number(db.prepare("INSERT INTO enhancement_requests (app_slug, user_name, message, status) VALUES (?, 'Rita', 'please add dark mode', 'new')")
  .run(slug).lastInsertRowid);
const body = (source) => db.prepare('SELECT body_text, body_html FROM email_queue WHERE source = ?').all(source);

beforeEach(() => {
  db.prepare('DELETE FROM email_queue').run();
  delete process.env.CRANE_DOMAIN;
  delete process.env.BASE_URL;
});

test('new request mail links to the request page when CRANE_DOMAIN is set', () => {
  process.env.CRANE_DOMAIN = 'crane.example.test';
  const id = request('linky');
  notifyAppAdminsOfNewRequest(id);
  const rows = body('new-request');
  assert.equal(rows.length, 1);
  assert.ok(rows[0].body_text.includes(`Open the request: https://crane.example.test/requests/${id}\n`), rows[0].body_text);
  assert.ok(!rows[0].body_text.includes('Review it in AppCrane -> Requests.'), rows[0].body_text);
  // The branded HTML part carries the same link, inline and as its button.
  assert.ok(rows[0].body_html.includes(`<a href="https://crane.example.test/requests/${id}"`), rows[0].body_html);
  assert.ok(rows[0].body_html.includes('>Open the request</a>'), rows[0].body_html);
});

test('new request mail uses BASE_URL when there is no CRANE_DOMAIN', () => {
  process.env.BASE_URL = 'http://10.0.0.5:5001';
  const id = request('linky');
  notifyAppAdminsOfNewRequest(id);
  const [row] = body('new-request');
  assert.ok(row.body_text.includes(`Open the request: http://10.0.0.5:5001/requests/${id}\n`), row.body_text);
});

test('no public address: no link, the old sentence stays', () => {
  const id = request('linky');
  notifyAppAdminsOfNewRequest(id);
  const [row] = body('new-request');
  assert.ok(row.body_text.includes('Review it in AppCrane -> Requests.'), row.body_text);
  assert.ok(!row.body_text.includes('Open the request'), row.body_text);
  assert.ok(!row.body_text.includes('localhost'), row.body_text);
  assert.ok(row.body_html.includes('Review it in AppCrane -&gt; Requests.'), row.body_html);
  assert.ok(!row.body_html.includes('localhost') && !row.body_html.includes('Open the request'), row.body_html);
});

test('platform request mail links to the request page, and keeps the sentence without an address', () => {
  process.env.CRANE_DOMAIN = 'crane.example.test';
  const id = request('_platform');
  notifyPlatformAdminsOfPlatformRequest(id);
  let [row] = body('platform-request');
  assert.ok(row.body_text.includes(`Open the request: https://crane.example.test/requests/${id}\n`), row.body_text);

  db.prepare('DELETE FROM email_queue').run();
  delete process.env.CRANE_DOMAIN;
  const id2 = request('_platform');
  notifyPlatformAdminsOfPlatformRequest(id2);
  [row] = body('platform-request');
  assert.ok(row.body_text.includes('Review it in AppCrane -> Requests.'), row.body_text);
  assert.ok(!row.body_text.includes('Open the request'), row.body_text);
});

test('access request mail opens the page with Approve and Deny, or has no link without an address', () => {
  const ask = () => { const id = request('linky'); db.prepare("UPDATE enhancement_requests SET kind = 'access', message = 'Access request for app linky' WHERE id = ?").run(id); return id; };
  process.env.CRANE_DOMAIN = 'crane.example.test';
  const id = ask();
  notifyAppAdminsOfNewRequest(id);
  const [row] = body('access-request');
  const link = `https://crane.example.test/decide?app=linky&access=${id}`;
  assert.ok(row.body_text.includes(`Approve or deny it: ${link}\n`), row.body_text);
  assert.ok(row.body_html.includes('>Approve or deny</a>'), row.body_html);
  assert.ok(!row.body_html.includes('/app?slug='), 'not the Manage page, which an app admin cannot open');
  delete process.env.CRANE_DOMAIN;
  db.prepare('DELETE FROM email_queue').run();
  notifyAppAdminsOfNewRequest(ask());
  const [plain] = body('access-request');
  assert.ok(!/localhost|https?:\/\/[^"]*decide/.test(plain.body_text + plain.body_html), plain.body_text);
});
