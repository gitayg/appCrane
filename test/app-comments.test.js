import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Comments pinned on an app's sandbox or previews (services/appComments/):
// for the people who can open the app, kept on the app when a preview goes.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-comments-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.example.test';
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { sendCommentMail } = await import('../server/services/appComments/mail.js');
const { errorHandler } = await import('../server/utils/errors.js');

const app = express();
app.use(express.json());
app.use('/api', (await import('../server/routes/appComments.js')).default);
app.use(errorHandler);
const srv = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
after(() => srv.close());

function person(name, role = 'user') {
  const id = Number(db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES (?,?,?,1,'human')").run(name, `${name}@t.test`, role).lastInsertRowid);
  const key = generateApiKey('user');
  db.prepare('UPDATE users SET api_key_hash = ? WHERE id = ?').run(hashApiKey(key), id);
  return { ...db.prepare('SELECT * FROM users WHERE id = ?').get(id), key };
}
let slot = 1;
const addApp = (slug) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'upload')").run(slug, slug, slot++).lastInsertRowid);
const role = (a, u, r) => db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(a, u.id, r);
const call = async (u, method, path, body) => {
  const r = await fetch(`http://127.0.0.1:${srv.address().port}/api/apps/${path}`, { method, headers: { 'content-type': 'application/json', ...(u ? { 'x-api-key': u.key } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => null) };
};

const [owner, ann, bob, stranger] = ['owner', 'ann', 'bob', 'stranger'].map((n) => person(n));
const shop = addApp('shop'), other = addApp('other');
role(shop, owner, 'owner'); role(shop, ann, 'user'); role(shop, bob, 'user'); role(other, ann, 'owner');
db.prepare("INSERT INTO deployments (app_id, env, status, commit_hash) VALUES (?, 'sandbox', 'live', 'abcdef1234567890')").run(shop);
const pv = addApp('shop-pr-7');
db.prepare("INSERT INTO app_previews (app_id,parent_id,branch,source,pr_number,status,wanted_sha,deployed_sha) VALUES (?,?,'blue','pull_request',7,'live',?,?)").run(pv, shop, 'b'.repeat(40), 'b'.repeat(40));
for (const [u, r] of [[owner, 'owner'], [ann, 'user'], [bob, 'user']]) db.prepare('INSERT OR IGNORE INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(pv, u.id, r);

const PIN = { body: 'Make this bigger', page: '/cart?token=secret', selector: 'main > button', element: 'Pay', off_x: 0.5, off_y: 0.25 };

test('a member pins, replies and resolves; a stranger sees nothing', async () => {
  const made = await call(ann, 'POST', 'shop/comments', PIN);
  assert.equal(made.status, 201, JSON.stringify(made.body));
  const t = made.body.thread;
  assert.deepEqual([t.page, t.commit, t.author.name, t.preview, t.off_x], ['/cart', 'abcdef12', 'ann', null, 0.5], 'the query string is not kept');
  assert.equal((await call(bob, 'POST', `shop/comments/${t.id}/replies`, { body: 'Agreed' })).body.thread.replies[0].author.name, 'bob');
  assert.equal((await call(bob, 'PATCH', `shop/comments/${t.id}`, { resolved: true })).body.thread.resolved_by, 'bob');
  assert.equal((await call(ann, 'GET', 'shop/comments?status=open')).body.threads.length, 0);
  assert.equal((await call(ann, 'POST', `shop/comments/${t.id}/replies`, { body: 'Not yet' })).body.thread.resolved_at, null, 'a reply opens it again');
  for (const [m, p, b] of [['GET', 'shop/comments'], ['POST', 'shop/comments', PIN], ['POST', `shop/comments/${t.id}/replies`, { body: 'x' }], ['PATCH', `shop/comments/${t.id}`, { resolved: true }], ['DELETE', `shop/comments/${t.id}`]]) {
    assert.ok([403, 404].includes((await call(stranger, m, p, b)).status), `${m} ${p}`);
    assert.equal((await call(null, m, p, b)).status, 401, `${m} ${p}`);
  }
});

test('an id of one app is not reachable through another', async () => {
  const t = (await call(ann, 'POST', 'shop/comments', PIN)).body.thread;
  assert.equal((await call(ann, 'PATCH', `other/comments/${t.id}`, { resolved: true })).status, 404);
  assert.equal((await call(ann, 'DELETE', `other/comments/${t.id}`)).status, 404);
  assert.equal((await call(ann, 'PATCH', `shop-pr-7/comments/${t.id}`, { resolved: true })).status, 404);
});

test('only the author or the owner deletes; the thread goes with its first comment', async () => {
  const t = (await call(ann, 'POST', 'shop/comments', PIN)).body.thread;
  const r = (await call(bob, 'POST', `shop/comments/${t.id}/replies`, { body: 'hm' })).body.thread.replies[0];
  assert.equal((await call(bob, 'DELETE', `shop/comments/${t.id}`)).status, 403);
  assert.equal((await call(owner, 'DELETE', `shop/comments/${t.id}`)).status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_comments WHERE id IN (?, ?)').get(t.id, r.id).n, 0);
});

test('a preview comment belongs to the app and outlives the preview', async () => {
  const t = (await call(bob, 'POST', 'shop-pr-7/comments', { body: 'Blue is wrong', page: '/' })).body.thread;
  assert.deepEqual([t.preview, t.commit], [{ slug: 'shop-pr-7', branch: 'blue' }, 'bbbbbbbb']);
  assert.ok(!(await call(ann, 'GET', 'shop/comments')).body.threads.some((x) => x.id === t.id), 'not on the sandbox');
  assert.deepEqual((await call(ann, 'GET', 'shop-pr-7/comments')).body.threads.map((x) => x.id), [t.id]);
  db.prepare('DELETE FROM app_previews WHERE app_id = ?').run(pv);
  db.prepare('DELETE FROM apps WHERE id = ?').run(pv);
  assert.ok((await call(ann, 'GET', 'shop/comments?everywhere=1')).body.threads.some((x) => x.id === t.id));
});

test('input is checked', async () => {
  for (const b of [{}, { body: ' ' }, { body: 'x'.repeat(4001) }, { body: 'x', page: 'https://evil.test' }, { body: 'x', page: '//evil.test' }, { body: 'x', off_x: 2 }, { body: 'x', selector: 5 }]) {
    assert.equal((await call(ann, 'POST', 'shop/comments', b)).status, 400, JSON.stringify(b).slice(0, 60));
  }
  assert.equal((await call(ann, 'GET', 'shop/comments?status=nope')).status, 400);
});

test('an agent reads open comments and answers under its user, marked as an agent', async () => {
  const as = async (u, name, args) => JSON.parse((await callTool(u, name, args)).content[0].text);
  const list = await as(ann, 'appcrane_list_comments', { slug: 'shop' });
  assert.ok(list.threads.length && list.threads.every((t) => !t.resolved_at));
  const out = await as(ann, 'appcrane_reply_comment', { slug: 'shop', id: list.threads[0].id, body: 'Done', resolve: true });
  assert.equal(out.thread.replies.at(-1).via_agent, true);
  assert.ok(out.thread.resolved_at);
  await assert.rejects(as(stranger, 'appcrane_list_comments', { slug: 'shop' }), /Forbidden|access|not found/i);
});

test('one mail per person for a round, never about your own, never to someone without access', async () => {
  db.prepare('DELETE FROM app_comments').run();
  const t = (await call(ann, 'POST', 'shop/comments', { ...PIN, body: '<b>first</b>' })).body.thread;
  await call(bob, 'POST', `shop/comments/${t.id}/replies`, { body: 'second' });
  const mails = [];
  const go = () => sendCommentMail({ enqueue: (m) => { mails.push(m); return { id: 1 }; } });
  assert.equal(go(), 0, 'still being written');
  db.prepare("UPDATE app_comments SET created_at = datetime('now', '-5 minutes')").run();
  assert.equal(go(), 3);
  const to = Object.fromEntries(mails.map((m) => [m.to, m]));
  assert.deepEqual(Object.keys(to).sort(), ['ann@t.test', 'bob@t.test', 'owner@t.test']);
  assert.match(to['owner@t.test'].text, /first[\s\S]*second/);
  assert.ok(!to['ann@t.test'].text.includes('first') && to['ann@t.test'].text.includes('second'));
  assert.ok(to['owner@t.test'].html.includes('&lt;b&gt;first') && !to['owner@t.test'].html.includes('<b>first'));
  assert.ok(to['owner@t.test'].text.includes(`https://crane.example.test/launch/shop?comment=${t.id}`));
  assert.equal(go(), 0, 'sent once');

  db.prepare('DELETE FROM app_user_roles WHERE user_id = ? AND app_id = ?').run(ann.id, shop);
  await call(owner, 'POST', `shop/comments/${t.id}/replies`, { body: 'third' });
  db.prepare("UPDATE app_comments SET created_at = datetime('now', '-5 minutes')").run();
  mails.length = 0;
  go();
  assert.deepEqual(mails.map((m) => m.to), ['bob@t.test']);
});
