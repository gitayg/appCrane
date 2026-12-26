import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// AppCrane masked secrets in old audit rows after they were sealed and left no
// record, so the integrity check failed for good. A signed amendment names
// exactly those rows and their content now; any other change still fails.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-audit-amend-'));
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'silent';
const { initDb, getDb } = await import('../server/db.js');
const { scrubLegacyAuditSecrets, amendEarlierScrub } = await import('../server/services/auditLegacyScrub.js');
const chain = await import('../server/services/auditChain.js');
initDb();
const db = getDb();
const FLAG = 'audit_legacy_secret_scrub_v1';
const AMENDED = 'audit_legacy_secret_scrub_amended_v1';

const userId = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('u','u@t.test','user','h',1,'human')").run().lastInsertRowid);
const ins = db.prepare('INSERT INTO audit_log (user_id, action, detail) VALUES (?, ?, ?)');
const add = (args, action = 'mcp.appcrane_set_secret') => Number(ins.run(userId, action, JSON.stringify({ args })).lastInsertRowid);
const seal = async () => { await chain.sealNew(); chain.checkpointNow(); };
const setDetail = (id, detail) => db.prepare('UPDATE audit_log SET detail = ? WHERE id = ?').run(detail, id);
const detail = (id) => db.prepare('SELECT detail FROM audit_log WHERE id = ?').get(id).detail;
const reset = () => {
  db.exec('DELETE FROM audit_log; DELETE FROM audit_chain; DELETE FROM audit_chain_checkpoints; DELETE FROM events;');
  db.prepare('DELETE FROM settings WHERE key IN (?, ?)').run(FLAG, AMENDED);
};
const modified = (r) => r.problems.filter((p) => p.type === 'modified').map((p) => p.row_id);

test('a scrub of sealed rows keeps the chain intact, and a later edit of the same row is still caught', async () => {
  reset();
  const a = add({ key: 'A', value: 'plain-secret' });
  add({ key: 'B', slug: 'demo' }, 'deploy');
  await seal();
  assert.equal(scrubLegacyAuditSecrets(db).rows, 1);
  assert.ok(!detail(a).includes('plain-secret'));
  let r = await chain.verifyChain({ db });
  assert.equal(r.ok, true, JSON.stringify(r.problems));
  assert.equal(r.amended, 1);

  db.prepare('UPDATE audit_log SET user_id = NULL WHERE id = ?').run(a);
  r = await chain.verifyChain({ db });
  assert.equal(r.ok, true, 'deleting the user is still told apart from an edit');

  setDetail(a, detail(a).replace('"A"', '"Z"'));
  r = await chain.verifyChain({ db });
  assert.deepEqual(modified(r), [a]);
});

test('a row already edited before the scrub is not excused by it', async () => {
  reset();
  const a = add({ key: 'A', value: 'plain-secret' });
  await seal();
  setDetail(a, JSON.stringify({ args: { key: 'FORGED', value: 'plain-secret' } }));
  scrubLegacyAuditSecrets(db);
  assert.deepEqual(modified(await chain.verifyChain({ db })), [a]);
});

// What v2.136.0 to v2.200.0 left behind: masked rows, the flag, no record.
async function legacyState(count) {
  reset();
  const ids = [];
  for (let i = 0; i < count; i++) ids.push(add({ key: `K${i}`, value: `secret-${i}` }));
  const other = add({ slug: 'demo' }, 'deploy');
  await seal();
  ids.forEach((id, i) => setDetail(id, JSON.stringify({ args: { key: `K${i}`, value: '[redacted:8 chars]' } })));
  db.prepare("INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))").run(FLAG, String(count));
  return { ids, other };
}

test('an earlier scrub is amended once at boot; other tampering stays reported', async () => {
  const { ids, other } = await legacyState(3);
  setDetail(other, JSON.stringify({ args: { slug: 'someone-else' } }));
  assert.deepEqual(modified(await chain.verifyChain({ db })), [...ids, other]);
  assert.deepEqual(scrubLegacyAuditSecrets(db), { skipped: true });
  const r = await chain.verifyChain({ db });
  assert.deepEqual(modified(r), [other]);
  assert.equal(r.amended, 3);

  setDetail(ids[0], JSON.stringify({ args: { key: 'LATER', value: '[redacted:8 chars]' } }));
  assert.equal(amendEarlierScrub(db), 0, 'runs once');
  assert.deepEqual(modified(await chain.verifyChain({ db })), [ids[0], other]);
});

test('more masked rows than the scrub counted: nothing is accepted', async () => {
  const { ids } = await legacyState(2);
  db.prepare('UPDATE settings SET value = ? WHERE key = ?').run('1', FLAG);
  assert.equal(amendEarlierScrub(db), 0);
  assert.deepEqual(modified(await chain.verifyChain({ db })), ids);
});

test('an amendment not signed with the key is refused', async () => {
  const { ids } = await legacyState(1);
  scrubLegacyAuditSecrets(db);
  const c = db.prepare("SELECT * FROM audit_chain_checkpoints WHERE kind = 'amendment'").get();
  db.prepare('DELETE FROM audit_chain_checkpoints WHERE id = ?').run(c.id);
  db.prepare(`INSERT INTO audit_chain_checkpoints (kind, src, data, created_at, prev_signature, signature) VALUES ('amendment', 'audit_log', ?, ?, ?, ?)`)
    .run(c.data, c.created_at, c.prev_signature, 'ab'.repeat(32));
  const r = await chain.verifyChain({ db });
  assert.deepEqual(modified(r), ids);
  assert.ok(r.problems.some((p) => p.type === 'forged_checkpoint'));
});
