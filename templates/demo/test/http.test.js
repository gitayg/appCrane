import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signedHeaders } from './helpers.js';
import { createHandler } from '../server/app.js';
import { openStore } from '../server/store.js';

const dir = mkdtempSync(join(tmpdir(), 'demo-app-'));
const file = join(dir, 'requests.json');
const server = createServer(createHandler({ version: 'test', store: openStore(file), publicDir: new URL('../public', import.meta.url).pathname }));
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;
after(() => { server.close(); rmSync(dir, { recursive: true, force: true }); });

const post = (path, body, who) => fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json', ...signedHeaders(who) }, body: JSON.stringify(body) });

test('health is open, everything else needs a signed identity', async () => {
  assert.equal((await fetch(`${base}/api/health`)).status, 200);
  assert.equal((await fetch(`${base}/`)).status, 401);
  assert.equal((await fetch(`${base}/`, { headers: signedHeaders() })).status, 200);
});

test('anyone can ask, only an app admin can approve, and it is kept on disk', async () => {
  const { request } = await (await post('/api/requests', { item: 'Keyboard' })).json();
  assert.equal(request.by, 'Test Person');
  assert.equal((await post(`/api/requests/${request.id}/approved`, {})).status, 403);
  assert.equal((await post(`/api/requests/${request.id}/approved`, {}, { appRole: 'admin' })).status, 200);
  assert.equal(openStore(file).list()[0].status, 'approved');
  assert.equal((await post('/api/requests', { item: '  ' })).status, 400);
  assert.equal((await fetch(`${base}/api/requests`, { method: 'POST', headers: signedHeaders(), body: '{"item":"x"}' })).status, 415);
});
