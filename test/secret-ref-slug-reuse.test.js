import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Two ways an app reached secrets outside its own path_prefix:
// 1. 1Password takes ids. The prefix was matched on the reference text, so
//    ref+op://Shared/<id of another app's item>/field passed the check and
//    read that item. The prefix is now matched on the names the ids resolve to.
// 2. {slug} prefixes hand an app the store paths named after its slug, so an app
//    created with a deleted app's slug read that app's items. Refused now.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-slug-reuse-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { createConnection } = await import('../server/services/externalSecrets/connections.js');
const { resolveExternalRef, checkExternalRef } = await import('../server/services/externalSecrets/resolve.js');
initDb();
const db = getDb();

const VAULT = 'v'.repeat(26), MINE = 'a'.repeat(26), THEIRS = 'b'.repeat(26);
const items = { [MINE]: { id: MINE, title: 'opa', fields: [{ id: 'f', label: 'password', value: 'mine' }] },
  [THEIRS]: { id: THEIRS, title: 'victim', fields: [{ id: 'f', label: 'password', value: 'THEIRS' }] } };
const srv = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (j) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(j)); };
  const filter = /(?:name|title) eq "(.*)"/.exec(u.searchParams.get('filter') || '')?.[1];
  if (u.pathname === '/v1/vaults') return send([{ id: VAULT, name: 'Shared' }].filter((v) => !filter || v.name === filter));
  if (u.pathname === `/v1/vaults/${VAULT}`) return send({ id: VAULT, name: 'Shared' });
  if (u.pathname === `/v1/vaults/${VAULT}/items`) return send(Object.values(items).filter((i) => !filter || i.title === filter));
  const m = new RegExp(`^/v1/vaults/${VAULT}/items/(\\w+)$`).exec(u.pathname);
  if (m && items[m[1]]) return send(items[m[1]]);
  res.statusCode = 404; send({});
});
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
after(() => srv.close());

let slot = 17000;
const mkApp = (slug) => {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch) VALUES (?,?,?,'managed','main')").run(slug, slug, slot++).lastInsertRowid);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
};
createConnection({ name: 'op-connect', provider: 'onepassword', settings: { connect_url: `http://127.0.0.1:${srv.address().port}`, path_prefix: 'Shared/{slug}' }, credentials: { token: 't' } });

test('1Password Connect: an item named by its own title inside the prefix resolves', async () => {
  const app = mkApp('opa');
  assert.equal((await resolveExternalRef(app, 'ref+op://Shared/opa/password?connection=op-connect')).value, 'mine');
});

test('1Password Connect: an id that resolves to another app\'s item is refused', async () => {
  const app = mkApp('opb');
  db.prepare("UPDATE apps SET slug = ? WHERE id = ?").run(THEIRS, app.id);
  const row = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
  await assert.rejects(resolveExternalRef(row, `ref+op://Shared/${THEIRS}/password?connection=op-connect`), /outside this connection's path_prefix/);
});

test('1Password CLI: an id is checked against the names op reports', async () => {
  const fake = join(ROOT, 'op');
  writeFileSync(fake, `#!/bin/sh
if [ "$1" = item ]; then echo '{"title":"victim","vault":{"name":"Shared"}}'; exit 0; fi
printf THEIRS
`, { mode: 0o755 });
  process.env.APPCRANE_OP_CLI = fake;
  createConnection({ name: 'op-cli', provider: 'onepassword', settings: { mode: 'service_account', path_prefix: 'Shared/{slug}' }, credentials: { token: 't' } });
  const app = mkApp('opc');
  db.prepare("UPDATE apps SET slug = ? WHERE id = ?").run('c'.repeat(26), app.id);
  const row = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
  await assert.rejects(resolveExternalRef(row, `ref+op://Shared/${'c'.repeat(26)}/password?connection=op-cli`), /outside this connection's path_prefix/);
});

test('an app created with a deleted app\'s slug cannot use a {slug}-scoped connection', () => {
  const first = mkApp('reused');
  assert.doesNotThrow(() => checkExternalRef(first, 'ref+op://Shared/reused/password?connection=op-connect'));
  db.prepare('DELETE FROM apps WHERE id = ?').run(first.id);
  const second = mkApp('reused');
  assert.throws(() => checkExternalRef(second, 'ref+op://Shared/reused/password?connection=op-connect'), (e) => e.code === 'SECRET_REF_SLUG_REUSED');
});

test('a slug another app renamed away from counts as held before', () => {
  const old = mkApp('was-here');
  db.prepare("INSERT INTO app_slug_renames (app_id, old_slug, new_slug, renamed_at) VALUES (?, 'was-here', 'moved-on', datetime('now', '-1 minute'))").run(old.id);
  db.prepare("UPDATE apps SET slug = 'moved-on', created_at = datetime('now', '-2 minutes') WHERE id = ?").run(old.id);
  const next = mkApp('was-here');
  assert.throws(() => checkExternalRef(next, 'ref+op://Shared/was-here/password?connection=op-connect'), (e) => e.code === 'SECRET_REF_SLUG_REUSED');
  const moved = db.prepare('SELECT * FROM apps WHERE id = ?').get(old.id);
  assert.doesNotThrow(() => checkExternalRef(moved, 'ref+op://Shared/moved-on/password?connection=op-connect'), 'the app that renamed is not affected');
});

test('the retire trigger exists, so a migration that rebuilds apps cannot drop it silently', () => {
  assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'apps_retire_slug_on_delete'").get());
});
