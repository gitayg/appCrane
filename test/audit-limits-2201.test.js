import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readdirSync, existsSync, mkdirSync, rmSync, readFileSync, truncateSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync } from 'child_process';
import { gzipSync } from 'zlib';
import AdmZip from 'adm-zip';

// Limits on what one person's upload or download may cost the server, and one
// owner per app address (v2.201.0).
const ROOT = mkdtempSync(join(tmpdir(), 'crane-limits-'));
Object.assign(process.env, { DATA_DIR: ROOT, LOG_LEVEL: 'error', ENCRYPTION_KEY: 'a'.repeat(64), CRANE_DOMAIN: 'crane.example.test', STAGED_USER_MAX_BYTES: '1000' });
const { initDb, getDb } = await import('../server/db.js');
await initDb();
const db = getDb();
const X = await import('../server/utils/safeExtract.js');
const Q = await import('../server/services/stagingQuota.js');
const A = await import('../server/services/domainAliases.js');
after(() => rmSync(ROOT, { recursive: true, force: true }));
const dir = (n) => mkdtempSync(join(ROOT, `${n}-`));
const MB = 1024 * 1024;

test('a zip that unpacks past the limit is refused before anything is written', async () => {
  const z = new AdmZip();
  z.addFile('a.bin', Buffer.alloc(3 * MB));
  const p = join(dir('z'), 'a.zip'), dest = dir('out');
  z.writeZip(p);
  await assert.rejects(X.safeExtractZip(p, dest, { maxBytes: 2 * MB }), /too large/);
  assert.deepEqual(readdirSync(dest), []);
  await X.safeExtractZip(p, dest, { maxBytes: 4 * MB });
  assert.equal(readFileSync(join(dest, 'a.bin')).length, 3 * MB);
});

test('a zip entry that lies about its size does not get past the limit', async () => {
  const z = new AdmZip();
  z.addFile('a.bin', Buffer.alloc(3 * MB));
  const buf = z.toBuffer();
  for (let i = 0; i < buf.length - 4; i++) {
    if (buf.readUInt32LE(i) === 0x02014b50) buf.writeUInt32LE(10, i + 24);
    if (buf.readUInt32LE(i) === 0x04034b50) buf.writeUInt32LE(10, i + 22);
  }
  const p = join(dir('z'), 'lie.zip'), dest = dir('out');
  writeFileSync(p, buf);
  await X.safeExtractZip(p, dest, { maxBytes: MB }).catch(() => {});
  const f = join(dest, 'a.bin');
  assert.ok(!existsSync(f) || readFileSync(f).length <= MB);
});

test('a tar.gz is stopped at the limit, sparse files included; a normal one unpacks', async () => {
  const src = dir('src');
  writeFileSync(join(src, 'a.bin'), Buffer.alloc(3 * MB));
  const p = join(dir('t'), 'a.tgz');
  execFileSync('tar', ['-czf', p, '-C', src, '.']);
  await assert.rejects(X.safeExtractTarGz(p, dir('out'), { maxBytes: 2 * MB }), /too large/);
  const ok = dir('out');
  await X.safeExtractTarGz(p, ok, { maxBytes: 4 * MB });
  assert.equal(readFileSync(join(ok, 'a.bin')).length, 3 * MB);

  const sp = dir('sparse');
  writeFileSync(join(sp, 's.bin'), 'x');
  truncateSync(join(sp, 's.bin'), 50 * MB);
  const sparse = join(dir('t'), 's.tgz');
  execFileSync('tar', ['-S', '-czf', sparse, '-C', sp, '.']);
  await assert.rejects(X.safeExtractTarGz(sparse, dir('out'), { maxBytes: 2 * MB }), /too large/);
});

test('a broken tar.gz fails with a reason instead of hanging', async () => {
  const p = join(dir('t'), 'bad.tgz');
  writeFileSync(p, gzipSync(Buffer.from('not a tar at all'.repeat(1000))));
  await assert.rejects(X.safeExtractTarGz(p, dir('out')), /tar failed/);
  writeFileSync(p, 'plain');
  await assert.rejects(X.safeExtractTarGz(p, dir('out')));
});

test('a large archive does not stop the event loop', async () => {
  const z = new AdmZip();
  for (let i = 0; i < 8; i++) z.addFile(`f${i}.bin`, Buffer.alloc(16 * MB));
  const p = join(dir('z'), 'big.zip');
  z.writeZip(p);
  let ticks = 0;
  const t = setInterval(() => { ticks++; }, 5);
  await X.safeExtractZip(p, dir('out'));
  clearInterval(t);
  assert.ok(ticks > 3, `${ticks} timer ticks while unpacking`);
});

test('staged bytes are counted per person over rows, promised uploads and uploads in flight', () => {
  const uid = (n) => Number(db.prepare("INSERT INTO users (name, email, api_key_hash, role) VALUES (?, ?, ?, 'user')").run(n, `${n}@example.test`, n).lastInsertRowid);
  const a = uid('qa'), b = uid('qb');
  db.prepare("INSERT INTO staged_files (token, user_id, filename, size_bytes, sha256, scratch_path, expires_at) VALUES ('t', ?, 'f', 600, 'x', '/x', datetime('now', '+1 hour'))").run(a);
  Q.assertStagingRoom(a, 400);
  assert.throws(() => Q.assertStagingRoom(a, 401), (e) => e.code === 'STAGING_FULL' && e.status === 413);
  Q.assertStagingRoom(b, 1000);
  const release = Q.reserveStagingRoom(a, 300);
  assert.throws(() => Q.reserveStagingRoom(a, 200), /limit/);
  release(); release();
  assert.equal(Q.stagedBytes(a), 600);
  const h = join(ROOT, 'staged', 'chunk');
  mkdirSync(h, { recursive: true });
  writeFileSync(join(h, 'upload.json'), JSON.stringify({ user_id: b, filename: 'x' }));
  writeFileSync(join(h, 'x'), 'y'.repeat(70));
  assert.equal(Q.stagedBytes(b), 70);
});

test('an address belongs to one app: domain, alias and app hosts', () => {
  const mk = (slug, slot, domain) => { db.prepare("INSERT INTO apps (name, slug, slot, source_type, domain) VALUES (?, ?, ?, 'managed', ?)").run(slug, slug, slot, domain); return db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug); };
  const one = mk('one', 1, 'one.example.org'), two = mk('two', 2, null);
  A.addAlias(db, one, 'old.example.org');
  for (const d of ['one.example.org', 'ONE.example.org', 'old.example.org']) {
    assert.throws(() => A.claimDomain(db, d, two), (e) => e.code === 'DOMAIN_TAKEN', d);
    assert.throws(() => A.claimDomain(db, d), (e) => e.code === 'DOMAIN_TAKEN', `create ${d}`);
  }
  assert.equal(A.claimDomain(db, 'one.example.org', one), 'one.example.org');
  assert.equal(A.claimDomain(db, 'new.example.org', two), 'new.example.org');
  assert.equal(A.claimDomain(db, ''), null);
  assert.throws(() => A.claimDomain(db, 'crane.example.test', two));
  db.prepare("INSERT INTO settings (key, value) VALUES ('app_isolation_domain', 'apps.example.org')").run();
  for (const d of ['one.apps.example.org', 'three-sandbox.apps.example.org', 'apps.example.org']) {
    assert.throws(() => A.claimDomain(db, d, two), /own address/, d);
    assert.throws(() => A.addAlias(db, two, d), /own address/, d);
  }
});

test('a download is counted as it arrives, not by the length it declares', async () => {
  const R = await import('../server/services/remoteFetch.js');
  const src = readFileSync(new URL('../server/services/remoteFetch.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\.arrayBuffer\(\)/);
  const real = globalThis.fetch;
  let pulled = 0;
  globalThis.fetch = async () => new Response(new ReadableStream({ pull(c) { pulled += 16 * MB; c.enqueue(new Uint8Array(16 * MB)); } }), { headers: { 'content-length': '10' } });
  try { await assert.rejects(R.fetchToBuffer('https://1.1.1.1/x'), /over the/); } finally { globalThis.fetch = real; }
  assert.ok(pulled < 300 * MB, `${pulled} bytes read`);
});
