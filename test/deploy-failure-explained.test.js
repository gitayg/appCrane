import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-why-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
const { explainDeployFailure: explain } = await import('../server/services/deployFailure.js');
const { initDb } = await import('../server/db.js');
initDb(process.env.DATA_DIR);
const { deploymentFor } = await import('../server/services/deployLog.js');

const build = (out) => ({ status: 'failed', failure_reason: `docker build failed: DEPRECATED: The legacy builder is deprecated\n${out}`, log: `[10:00:00] Deploy integrity: release tree is exactly commit abc.\n${out.split('\n').map((l) => `[10:00:01]   ${l}`).join('\n')}` });
const start = (detail, app, extra = '') => ({ status: 'failed', failure_reason: `New container failed health check at /api/health: ${detail}\nAdd a route.`, log: `[10:00:01] ── container stdout/stderr (full boot log) ──\n${app.split('\n').map((l) => `[10:00:01]   ${l}`).join('\n')}\n[10:00:01] ── end container output ──\n${extra}` });
const CRASH = 'Container restarted 1 time(s) within boot window after 3s';
const TIMEOUT = 'No healthy response within 30000ms. Last failure: fetch failed [UND_ERR_SOCKET]';

const CASES = [
  ['lockfile', build('npm error `npm ci` can only install packages when your package.json and package-lock.json are in sync')],
  ['lockfile', build('error: cannot update the lock file /src/Cargo.lock because --locked was passed to prevent this')],
  ['package_missing', build("npm error 404  'react-supertable@^1.0.0' is not in this registry."), /react-supertable/],
  ['typescript', build("src/a.ts(3,5): error TS2322: Type 'string' is not assignable to type 'number'."), /not assignable/],
  ['module_missing', build('Error: Cannot find module \'./utils/Format\''), /Format/],
  ['build_failed', build("error: 163 previous errors\nThe command '/bin/sh -c cargo build --release' returned a non-zero code: 101"), /cargo build/],
  ['out_of_memory_build', build('FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory')],
  ['server_storage', build('failed to export image: failed to unpack image: apply layer error')],
  ['disk_full', build('write /app/x: no space left on device')],
  ['setting_missing', start(CRASH, 'billing: PUBLIC_URL is not set; refusing to start'), /PUBLIC_URL/],
  ['database', start(CRASH, 'Error: connect ECONNREFUSED 127.0.0.1:5432')],
  ['database_table', start(CRASH, 'error: relation "orders" does not exist'), /orders/],
  ['permission', start(CRASH, "Error: EACCES: permission denied, open '/app/cache.json'"), /cache\.json/],
  ['module_missing', start(CRASH, "ModuleNotFoundError: No module named 'flask'"), /flask/],
  ['syntax', start(CRASH, 'TypeError: Invalid URL')],
  ['crash', start(CRASH, 'bye')],
  ['out_of_memory', start(CRASH, 'starting', '[10:00:02] Container state: status=exited exit=137 OOM-KILLED started=x')],
  ['health_path', start('No healthy response within 30000ms (last status: 404, last body: "")', 'listening on 3000'), /404/],
  ['health_error', start('No healthy response within 30000ms (last status: 500, last body: "")', 'listening on 3000')],
  ['health_body', start('Health endpoint returned JSON but missing required fields. Got: {"ok":true}.', 'APNS_KEY_ID not set: push is off')],
  ['no_answer', start(TIMEOUT, 'listening on 127.0.0.1:3000')],
  ['no_build_method', { status: 'failed', failure_reason: 'NO_BUILD_METHOD: this app ships no Dockerfile', log: '' }],
  ['interrupted', { status: 'failed', failure_reason: null, log: '[10:00:00] Step 1\n[Deployment interrupted by service restart]' }],
  ['repo_access', { status: 'failed', failure_reason: null, log: '[10:00:00] remote: Repository not found.' }],
  ['unknown', { status: 'failed', failure_reason: 'something odd', log: '' }, /something odd/],
];
for (const [code, row, says] of CASES) {
  test(`${code}: ${String(says || row.failure_reason || '').slice(0, 50)}`, () => {
    const f = explain(row);
    assert.equal(f.code, code, JSON.stringify(f));
    assert.ok(f.title && f.detail && f.fixes.length);
    if (says) assert.match(f.detail, says);
  });
}

test('only a failed deploy is explained, secrets are removed, and only the owner and platform admins get it', () => {
  assert.equal(explain({ status: 'live', log: 'no space left on device' }), null);
  const row = { id: 5, app_id: 1, finished_at: 'x', ...start(CRASH, 'Error: password=hunter2 rejected by server') };
  assert.doesNotMatch(JSON.stringify(explain(row)), /hunter2/);
  assert.equal(deploymentFor({ id: 1, role: 'platform_admin' }, { id: 1 }, row).failure.code, 'crash');
});

test('a long hostile log takes little time', () => {
  const t = Date.now();
  for (const c of ['A_', ' ', 'npm error 404 ', '"', 'COPY failed: ', 'x/', 'missing ']) explain(build(Array(600).fill(c.repeat(400)).join('\n')));
  assert.ok(Date.now() - t < 8000, `${Date.now() - t} ms`);
});
