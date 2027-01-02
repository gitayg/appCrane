import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, symlinkSync, utimesSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Files staged by the MCP tools sit in staged/mcp-XXXXXX or staged/url-XXXXXX,
// not in a folder named after their token. The sweeper looked for the token's
// folder only: it dropped the row and left the file on disk for good.
const DATA = mkdtempSync(join(tmpdir(), 'crane-staged-left-'));
process.env.DATA_DIR = DATA;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const uid = Number(db.prepare("INSERT INTO users (name, email) VALUES ('Dana', 'dana@example.test')").run().lastInsertRowid);
const { sweepStagedFiles } = await import('../server/routes/files.js');
const ROOT = join(DATA, 'staged');

function folder(name, { daysOld = 0, file = 'b.zip' } = {}) {
  const dir = join(ROOT, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, file), 'x');
  if (daysOld) { const t = new Date(Date.now() - daysOld * 86400_000); utimesSync(dir, t, t); }
  return dir;
}
const row = (token, path, when) => db.prepare(`INSERT INTO staged_files (token, user_id, filename, size_bytes, sha256, scratch_path, expires_at)
  VALUES (?, ?, 'b.zip', 1, 'x', ?, datetime('now', ?))`).run(token, uid, path, when);

test('an expired file staged by an MCP tool goes with its folder; a live one stays', () => {
  const gone = ['mcp-aaaaaa', 'url-bbbbbb', 'tokennamed'].map((n) => folder(n));
  gone.forEach((d, i) => row(i === 2 ? 'tokennamed' : `t${i}`, join(d, 'b.zip'), '-1 minute'));
  const live = folder('mcp-cccccc', { daysOld: 3 });
  row('live', join(live, 'b.zip'), '+1 hour');
  assert.equal(sweepStagedFiles(), 3);
  for (const d of gone) assert.equal(existsSync(d), false, d);
  assert.ok(existsSync(join(live, 'b.zip')));
  assert.deepEqual(db.prepare('SELECT token FROM staged_files').all().map((r) => r.token), ['live']);
});

test('old folders without a row are removed; new ones, chunked uploads and links are not', () => {
  const old = folder('url-dddddd', { daysOld: 2 });
  const fresh = folder('mcp-eeeeee');
  const chunked = folder('chunked', { daysOld: 2, file: 'upload.json' });
  const outside = join(DATA, 'outside'); mkdirSync(outside); writeFileSync(join(outside, 'keep'), 'x');
  symlinkSync(outside, join(ROOT, 'link'));
  sweepStagedFiles(Date.now() + 1000);
  assert.equal(existsSync(old), false);
  assert.ok(existsSync(fresh) && existsSync(chunked));
  sweepStagedFiles(Date.now() + 10 * 86400_000);
  assert.ok(existsSync(join(outside, 'keep')), 'a link is never followed or removed');
});

test('a row whose path points outside the staged folder removes nothing there', () => {
  const victim = join(DATA, 'apps', 'hub'); mkdirSync(victim, { recursive: true }); writeFileSync(join(victim, 'data'), 'x');
  for (const [i, p] of [join(victim, 'data'), join(ROOT, 'loose.zip'), ''].entries()) row(`bad${i}`, p, '-1 minute');
  sweepStagedFiles();
  assert.ok(existsSync(join(victim, 'data')));
  assert.ok(existsSync(ROOT));
});
