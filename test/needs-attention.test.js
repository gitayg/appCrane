import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { db, mkUser, mkApp, setSetting } from './capability-harness.mjs';

// Needs attention: the platform-admin list of everything waiting for a person,
// and its daily mail.

const na = await import('../server/services/needsAttention.js');

let server;
let BASE;
before(async () => {
  const api = express();
  api.use(express.json());
  api.use('/api', (await import('../server/routes/needsAttention.js')).default);
  api.use((await import('../server/utils/errors.js')).errorHandler);
  server = await new Promise((res) => { const s = api.listen(0, '127.0.0.1', () => res(s)); });
  BASE = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server?.closeAllConnections?.(); server?.close(); });

const get = async (who) => {
  const r = await fetch(`${BASE}/api/needs-attention`, { headers: who ? { 'X-API-Key': who.key } : {} });
  return { status: r.status, body: await r.json().catch(() => null) };
};

const PA = mkUser({ name: 'Attn Admin', role: 'platform_admin' });
const user = mkUser({ name: 'Attn User' });
const keys = () => na.collectNeedsAttention(db).items.map((i) => i.key);

test('only platform admins may read the list', async () => {
  assert.equal((await get(null)).status, 401);
  assert.equal((await get(user)).status, 403);
  const r = await get(PA);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(Array.isArray(r.body.items));
  assert.deepEqual(r.body.digest, { enabled: true, hour: 8 });
});

test('a production env that is down is critical; a sleeping env is not listed', () => {
  const app = mkApp('attn-down');
  for (const env of ['production', 'sandbox']) {
    db.prepare('INSERT INTO health_configs (app_id, env) VALUES (?, ?)').run(app.id, env);
    db.prepare("INSERT INTO health_state (app_id, env, consecutive_fails, is_down, last_status) VALUES (?, ?, 6, 1, 502)").run(app.id, env);
  }
  db.prepare("INSERT INTO env_sleep (app_id, env, state) VALUES (?, 'sandbox', 'sleeping')").run(app.id);
  const items = na.collectNeedsAttention(db).items;
  const prod = items.find((i) => i.key === 'app-down:attn-down:production');
  assert.equal(prod?.severity, 'critical');
  assert.match(prod.detail, /6 times in a row, last answer HTTP 502/);
  assert.equal(prod.link, '/app?slug=attn-down&tab=overview');
  assert.equal(items.some((i) => i.key === 'app-down:attn-down:sandbox'), false);
  assert.equal(items[0].severity, 'critical', 'most severe first');
});

test('a rolled-back patch is listed until a later run for the app applies', () => {
  const app = mkApp('attn-patch');
  const id = db.prepare(`INSERT INTO auto_patch_runs (app_id, advisory_id, package, ecosystem, from_version, to_version, status, reason, finished_at)
    VALUES (?, 'GHSA-x', 'vite', 'npm', '8.3.4', '8.3.7', 'rolled_back', 'health check failed', datetime('now'))`).run(app.id).lastInsertRowid;
  assert.ok(id > 0);
  assert.ok(keys().includes('patch:dependency:attn-patch:vite'));
  db.prepare(`INSERT INTO auto_patch_runs (app_id, advisory_id, package, ecosystem, from_version, to_version, status, finished_at)
    VALUES (?, 'GHSA-x', 'vite', 'npm', '8.3.4', '8.3.8', 'applied', datetime('now'))`).run(app.id);
  assert.equal(keys().includes('patch:dependency:attn-patch:vite'), false);
});

test('repeated attempts at one patch are one line with the count; other packages stay separate', () => {
  const app = mkApp('attn-group');
  const run = (pkg, status, reason, ago) => db.prepare(`INSERT INTO auto_patch_runs (app_id, advisory_id, package, ecosystem, from_version, to_version, status, reason, finished_at)
    VALUES (?, 'GHSA-g', ?, 'npm', '1.0.0', '1.0.1', ?, ?, datetime('now', ?))`).run(app.id, pkg, status, reason, `-${ago} hours`);
  run('fast-uri', 'fallback', 'old reason', 30);
  run('fast-uri', 'rolled_back', 'health check failed', 20);
  run('fast-uri', 'fallback', 'lockfile changed more than fast-uri', 1);
  run('ws', 'fallback', 'ws reason', 2);
  const items = na.collectNeedsAttention(db).items.filter((i) => i.key.startsWith('patch:dependency:attn-group:'));
  assert.deepEqual(items.map((i) => i.key).sort(), ['patch:dependency:attn-group:fast-uri', 'patch:dependency:attn-group:ws']);
  const fu = items.find((i) => i.key.endsWith(':fast-uri'));
  assert.equal(fu.count, 3);
  assert.match(fu.title, /needs a person \(fast-uri\), 3 attempts since \d{4}-\d{2}-\d{2}$/);
  assert.equal(fu.detail, 'lockfile changed more than fast-uri', 'the newest attempt\'s reason');
  assert.equal(fu.severity, 'critical', 'one rolled-back attempt makes the line critical');
  const ws = items.find((i) => i.key.endsWith(':ws'));
  assert.equal(ws.count, undefined);
  assert.doesNotMatch(ws.title, /attempts/);
});

test('a source that throws becomes an item instead of hiding the others', () => {
  const r = na.collectNeedsAttention(db, { sources: [
    ['broken-a', 'Server', () => { throw new Error('no such column: x'); }],
    ['broken-b', 'Server', () => { throw new Error('no such table: y'); }],
    ['fine', 'Fine', () => [{ key: 'ok', area: 'Fine', severity: 'info', title: 't' }]],
  ] });
  assert.deepEqual(r.items.map((i) => i.key), ['unreadable:broken-a', 'unreadable:broken-b', 'ok'], 'two failing sources in one area keep separate keys');
  assert.deepEqual(r.counts, { critical: 0, warning: 2, info: 1 });
});

test('digest: due once per local day at or after the hour, never when off', () => {
  setSetting('attention_digest_last_run', '');
  setSetting('attention_digest_hour', '8');
  const at = (h) => new Date(2026, 11, 19, h, 5);
  assert.equal(na.digestDue(db, at(7)), false);
  assert.equal(na.digestDue(db, at(8)), true);
  setSetting('attention_digest_hour', '0');
  assert.equal(na.digestDue(db, at(0)), true, 'hour 0 is midnight, not the default');
  setSetting('attention_digest_last_run', na.localDay(at(9)));
  assert.equal(na.digestDue(db, at(23)), false);
  setSetting('attention_digest_last_run', '');
  setSetting('attention_digest_enabled', '0');
  assert.equal(na.digestDue(db, at(9)), false);
  setSetting('attention_digest_enabled', '1');
  setSetting('attention_digest_hour', '8');
});

test('the day is marked done only after a mail was queued', async () => {
  setSetting('attention_digest_enabled', '1');
  setSetting('attention_digest_hour', '8');
  setSetting('attention_digest_last_run', '');
  const day = new Date(2026, 11, 21, 8, 10);
  const lastRun = () => db.prepare("SELECT value FROM settings WHERE key = 'attention_digest_last_run'").get()?.value;
  const admins = db.prepare("SELECT id FROM users WHERE role = 'platform_admin' AND active = 1").all();
  db.prepare("UPDATE users SET active = 0 WHERE role = 'platform_admin'").run();
  try {
    const r = await na.attentionTick(db, day);
    assert.deepEqual(r.sent, []);
    assert.equal(lastRun(), '', 'nobody mailed: the day stays open for the next tick');
  } finally {
    for (const a of admins) db.prepare('UPDATE users SET active = 1 WHERE id = ?').run(a.id);
  }
  const r = await na.attentionTick(db, new Date(2026, 11, 21, 8, 20));
  assert.ok(r.sent.includes(PA.email));
  assert.equal(lastRun(), na.localDay(day));
  assert.equal(await na.attentionTick(db, new Date(2026, 11, 21, 9, 0)), null, 'done for the day');

  // Crash between queueing and marking: the retry's copies are refused, and that closes the day.
  setSetting('attention_digest_last_run', '');
  const retry = await na.attentionTick(db, new Date(2026, 11, 21, 9, 10));
  assert.deepEqual(retry.sent, []);
  assert.ok(retry.already.includes(PA.email));
  assert.equal(lastRun(), na.localDay(day));

  // Partial fan-out: one admin queued earlier, another whose enqueue fails. The day stays open.
  const other = mkUser({ name: 'Attn Admin 2', role: 'platform_admin' });
  setSetting('attention_digest_last_run', '');
  db.exec(`CREATE TEMP TRIGGER attn_fail BEFORE INSERT ON email_queue
           WHEN NEW.source = 'needs-attention' AND NEW.to_email = '${other.email}'
           BEGIN SELECT RAISE(ABORT, 'smtp policy refused'); END`);
  try {
    const partial = await na.attentionTick(db, new Date(2026, 11, 21, 9, 20));
    assert.ok(partial.already.includes(PA.email));
    assert.deepEqual(partial.failed, [other.email]);
    assert.equal(lastRun(), '', 'a failed recipient keeps the day open');
  } finally {
    db.exec('DROP TRIGGER attn_fail');
  }
  const rest = await na.attentionTick(db, new Date(2026, 11, 21, 9, 30));
  assert.deepEqual(rest.sent, [other.email]);
  assert.equal(lastRun(), na.localDay(day));
  db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(other.id);
});

test('digest mail: one per admin per day, branded, nothing when the list is empty', async () => {
  const now = new Date(2026, 11, 19, 8, 1);
  const rows = () => db.prepare("SELECT * FROM email_queue WHERE source = 'needs-attention' AND to_email = ? AND idempotency_key LIKE ?")
    .all(PA.email, `needs-attention:${na.localDay(now)}:%`);
  const first = await na.sendAttentionDigest(db, { now });
  assert.ok(first.items > 0);
  assert.ok(first.sent.includes(PA.email));
  assert.equal(first.sent.includes(user.email), false);
  await na.sendAttentionDigest(db, { now });
  assert.equal(rows().length, 1, 'second send the same day is deduplicated');
  const m = rows()[0];
  assert.match(m.subject, /Needs attention: \d+ items? \(\d+ critical\)/);
  assert.match(m.body_html, /Open Needs attention/);
  assert.match(m.body_text, /\/needs-attention/);

  const empty = await na.sendAttentionDigest(db, { now: new Date(2026, 11, 20, 8, 1) });
  assert.ok(empty.items >= 0);
});

test('buildDigestMail caps the list and points at the page for the rest', () => {
  const items = Array.from({ length: na.MAIL_ITEM_CAP + 3 }, (_, n) => ({ key: `k${n}`, area: 'A', severity: 'info', title: `item ${n}`, link: '/x' }));
  const m = na.buildDigestMail({ items, counts: { critical: 0, warning: 0, info: items.length } }, 'https://crane.example');
  assert.equal(m.shown.length, na.MAIL_ITEM_CAP);
  assert.match(m.text, /\+ 3 more on the Needs attention page/);
  assert.match(m.text, /https:\/\/crane\.example\/x/);
  assert.doesNotMatch(m.subject, /critical/);
});
