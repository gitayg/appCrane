import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, chmodSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// removeAppImages (docker.js), run by appDelete.js before the apps row goes,
// also removes the app's OS-package layer images (autoPatch/packageLayerStore.js):
// the ones its image_package_layers rows name and any appcrane-pkglayer-<slug>
// tag a build left unrecorded. The docker shim keeps a tag store and, like the
// daemon, refuses `rmi` of an image another stored image was built on.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-del-layers-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';

const SHIM = join(process.env.DATA_DIR, 'bin');
const STORE = join(process.env.DATA_DIR, 'images.json');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), `#!/usr/bin/env node
const { readFileSync, writeFileSync } = require('fs');
const S = ${JSON.stringify(STORE)};
const a = process.argv.slice(2);
const st = JSON.parse(readFileSync(S, 'utf8'));
const find = (r) => st.images.find((i) => i.tags.includes(r));
if (a[0] === 'images') {
  const f = a.indexOf('--filter') >= 0 ? a[a.indexOf('--filter') + 1] : '';
  const m = /^reference=(.+):\\*$/.exec(f);
  if (m) { for (const i of st.images) for (const t of i.tags) if (t.startsWith(m[1] + ':')) console.log(t); }
  process.exit(0);
}
if (a[0] === 'image' && a[1] === 'inspect') { const i = find(a[2]); if (!i) { console.error('No such image'); process.exit(1); } console.log(i.id); process.exit(0); }
if (a[0] === 'rmi') {
  const i = find(a[1]);
  if (!i) { console.error('No such image: ' + a[1]); process.exit(1); }
  if (i.tags.length === 1 && st.images.some((c) => c.parent === i.id)) { console.error('conflict: image has dependent child images'); process.exit(1); }
  i.tags = i.tags.filter((t) => t !== a[1]);
  if (!i.tags.length) st.images = st.images.filter((x) => x !== i);
  writeFileSync(S, JSON.stringify(st));
  process.exit(0);
}
process.exit(0);
`);
chmodSync(join(SHIM, 'docker'), 0o755);
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const BASE = 'linuxserver/bookstack@sha256:' + 'b'.repeat(64);
writeFileSync(STORE, JSON.stringify({ images: [
  { id: 'sha256:base', tags: [BASE] },
  { id: 'sha256:l1', parent: 'sha256:base', tags: ['appcrane-pkglayer-bookstack:k1'] },
  { id: 'sha256:l2', parent: 'sha256:base', tags: ['appcrane-pkglayer-bookstack:k2'] },
  { id: 'sha256:l3', parent: 'sha256:other', tags: ['appcrane-pkglayer-bookstack-two:k9'] },
  { id: 'sha256:other', tags: ['nginx@sha256:' + 'c'.repeat(64)] },
] }));

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const app = db.prepare("INSERT INTO apps (name,slug,slot,source_type,image_ref,container_port,health_path) VALUES ('B','bookstack',41,'image',?,80,'/')").run(BASE).lastInsertRowid;
const two = db.prepare("INSERT INTO apps (name,slug,slot,source_type,image_ref,container_port,health_path) VALUES ('B2','bookstack-two',42,'image',?,80,'/')").run('nginx@sha256:' + 'c'.repeat(64)).lastInsertRowid;
const user = db.prepare("INSERT INTO users (name, email, role) VALUES ('t','t@example.test','user')").run().lastInsertRowid;
db.prepare("INSERT INTO deployments (app_id, env, status, deployed_by, image_ref) VALUES (?, 'production', 'live', ?, ?)").run(app, user, BASE);
const layer = db.prepare("INSERT INTO image_package_layers (app_id, base_ref, base_digest, distro, packages_json, layer_key, layer_ref, status) VALUES (?, ?, ?, 'alpine', '[]', ?, ?, 'active')");
layer.run(app, BASE, 'sha256:' + 'b'.repeat(64), 'k1', 'appcrane-pkglayer-bookstack:k1');
layer.run(two, BASE, 'sha256:' + 'b'.repeat(64), 'k9', 'appcrane-pkglayer-bookstack-two:k9');

const { removeAppImages } = await import('../server/services/docker.js');
const tags = () => JSON.parse(readFileSync(STORE, 'utf8')).images.flatMap((i) => i.tags);

test('deleting an app removes its package layers (recorded and unrecorded), then its base image; another app\'s layer stays', async () => {
  await removeAppImages(app, 'bookstack');
  const left = tags();
  assert.ok(!left.includes('appcrane-pkglayer-bookstack:k1'), 'the layer its row names is removed');
  assert.ok(!left.includes('appcrane-pkglayer-bookstack:k2'), 'an unrecorded layer under its tag is removed');
  assert.ok(left.includes('appcrane-pkglayer-bookstack-two:k9'), 'bookstack-two\'s layer is not this app\'s');
  assert.ok(left.includes('nginx@sha256:' + 'c'.repeat(64)));
  assert.ok(!left.includes(BASE), 'the base goes too: its layers were removed first');
});
