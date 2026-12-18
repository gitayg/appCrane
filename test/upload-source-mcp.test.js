import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// appcrane_create_app with source_type='upload': an app with no repository,
// whose releases arrive as bundles through appcrane_deploy_artifact. Before
// this, a holder of only an MCP key could not create one at all.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-uploadmcp-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

// Neither docker nor caddy may be reachable: app creation reloads Caddy and
// starts health checks, and this file asserts on database rows.
const SHIM = join(process.env.DATA_DIR, 'bin');
mkdirSync(SHIM, { recursive: true });
for (const bin of ['docker', 'caddy']) {
  writeFileSync(join(SHIM, bin), '#!/bin/sh\necho "not available" >&2\nexit 1\n', { mode: 0o755 });
}
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
(await import('../server/services/appLimit.js'))._setAppLimitForTests({ source: 'licence', limit: null });
const db = getDb();
const { callTool, getToolCatalog } = await import('../server/services/mcpTools.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');

const adminId = db.prepare(
  "INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('Admin','admin@x.io','platform_admin',?,1,'human')"
).run(hashApiKey(generateApiKey('dhk_admin'))).lastInsertRowid;
const admin = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId);
after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
});
const appRow = (slug) => db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);

test('an upload app is created with no repository and no image', async () => {
  await callTool(admin, 'appcrane_create_app', { name: 'Bundle', slug: 'bundle-app', source_type: 'upload' });
  const row = appRow('bundle-app');
  assert.equal(row.source_type, 'upload');
  assert.equal(row.github_url, null);
  assert.equal(row.image_ref, null);
});

test('an upload app with a github_url is refused, and creates nothing', async () => {
  await assert.rejects(
    () => callTool(admin, 'appcrane_create_app', {
      name: 'Mixed', slug: 'mixed-up', source_type: 'upload', github_url: 'https://github.com/me/site',
    }),
    /takes no github_url/,
  );
  assert.equal(appRow('mixed-up'), undefined);
});

test('an upload app with an image_ref is refused, and creates nothing', async () => {
  await assert.rejects(
    () => callTool(admin, 'appcrane_create_app', {
      name: 'Mixed', slug: 'mixed-img', source_type: 'upload', image_ref: 'nginx:1.27',
    }),
    /takes no image_ref/,
  );
  assert.equal(appRow('mixed-img'), undefined);
});

test('an unknown source_type is refused rather than stored', async () => {
  await assert.rejects(
    () => callTool(admin, 'appcrane_create_app', {
      name: 'Odd', slug: 'odd-src', source_type: 'ftp', github_url: 'https://github.com/me/site',
    }),
    /is not supported/,
  );
  assert.equal(appRow('odd-src'), undefined);
});

test('the schema offers upload', async () => {
  const tool = getToolCatalog(admin).find((t) => t.name === 'appcrane_create_app');
  assert.ok(tool.inputSchema.properties.source_type.enum.includes('upload'));
});

// The boot conversion (uploadConversion.js) turns upload apps into Crane-hosted
// repositories and then refuses their bundles with 409. It exists to move apps
// that were uploads before repositories existed; one created as an upload app on
// purpose must stay one, or its second release is refused.
test('a deliberately created upload app is not a boot-conversion candidate', async () => {
  const { candidateApps } = await import('../server/services/uploadConversion.js');
  await callTool(admin, 'appcrane_create_app', { name: 'Kept', slug: 'kept-upload', source_type: 'upload' });
  const ids = candidateApps(db).map((a) => a.slug);
  assert.ok(!ids.includes('kept-upload'), `kept-upload was selected for conversion: ${ids.join(', ')}`);
});

test('an upload app with no such record (an old one) is still converted', async () => {
  const { candidateApps } = await import('../server/services/uploadConversion.js');
  const slot = db.prepare('SELECT COALESCE(MAX(slot), 0) + 1 AS s FROM apps').get().s;
  db.prepare("INSERT INTO apps (name, slug, slot, source_type, created_by) VALUES ('Old', 'old-upload', ?, 'upload', ?)").run(slot, adminId);
  assert.ok(candidateApps(db).some((a) => a.slug === 'old-upload'));
});
