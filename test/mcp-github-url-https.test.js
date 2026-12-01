import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// POST /api/apps refuses a github_url that is not https; the MCP tools are a
// second gate on the same column and must refuse it too.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-mcp-ghhttps-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const SHIM = join(process.env.DATA_DIR, 'bin');
mkdirSync(SHIM, { recursive: true });
for (const bin of ['docker', 'caddy']) {
  writeFileSync(join(SHIM, bin), '#!/bin/sh\necho "not available" >&2\nexit 1\n', { mode: 0o755 });
}
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { callTool } = await import('../server/services/mcpTools.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');

const adminId = db.prepare(
  "INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('Admin','admin@x.io','platform_admin',?,1,'human')"
).run(hashApiKey(generateApiKey('dhk_admin'))).lastInsertRowid;
const admin = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId);
const appRow = (slug) => db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);

after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
});

test('appcrane_create_app refuses an http:// github_url and accepts https://', async () => {
  await assert.rejects(
    callTool(admin, 'appcrane_create_app', { name: 'Plain', slug: 'plain-http', github_url: 'http://github.com/o/r' }),
    /valid github\.com URL/,
  );
  assert.equal(appRow('plain-http'), undefined);
  await callTool(admin, 'appcrane_create_app', { name: 'Tls', slug: 'tls-https', github_url: 'https://github.com/o/r' });
  assert.equal(appRow('tls-https').github_url, 'https://github.com/o/r');
});

test('appcrane_update_app refuses an http:// github_url', async () => {
  await assert.rejects(
    callTool(admin, 'appcrane_update_app', { slug: 'tls-https', github_url: 'http://github.com/o/r2' }),
    /valid github\.com URL/,
  );
  assert.equal(appRow('tls-https').github_url, 'https://github.com/o/r');
});
