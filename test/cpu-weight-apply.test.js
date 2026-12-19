import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { applyCpuWeights, wantShares } from '../server/services/cpuWeightApply.js';
import { CPU_SHARES } from '../server/services/cpuPriority.js';

const row = (name, kind, shares) => ({ name, kind, label: name, shares, ours: kind !== 'other', cores: 0, uncapped: true });

function fakeMeasure(rows) {
  return async () => ({ error: null, containers: rows.map((r) => ({ ...r })) });
}

test('databases get the database weight, apps and helpers the app weight', () => {
  assert.equal(wantShares('db'), CPU_SHARES.db);
  assert.equal(wantShares('app'), CPU_SHARES.app);
  assert.equal(wantShares('helper'), CPU_SHARES.app);
});

test('only AppCrane containers at a weight AppCrane never sets are updated, in place', async () => {
  const rows = [
    row('appcrane-db-postgres', 'db', 1024),
    row('appcrane-db-mariadb', 'db', 0),
    row('appcrane-shop-production', 'app', 1024),
    row('appcrane-ok-production', 'app', CPU_SHARES.app),
    row('someone-elses', 'other', 1024),
  ];
  const calls = [];
  const docker = async (args) => {
    calls.push(args);
    const r = rows.find((x) => x.name === args[2]);
    r.shares = Number(args[1].split('=')[1]);
  };
  const out = await applyCpuWeights({ docker, measure: async () => fakeMeasure(rows)() });
  assert.deepEqual(calls, [
    ['update', `--cpu-shares=${CPU_SHARES.db}`, 'appcrane-db-postgres'],
    ['update', `--cpu-shares=${CPU_SHARES.db}`, 'appcrane-db-mariadb'],
    ['update', `--cpu-shares=${CPU_SHARES.app}`, 'appcrane-shop-production'],
  ]);
  assert.equal(out.applied.length, 3);
  assert.equal(out.applied[1].from, 1024, 'an unset weight is Docker\'s default 1024');
  assert.deepEqual(out.failed, []);
  assert.deepEqual(out.remaining, []);
  assert.ok(calls.every((a) => a[0] === 'update'), 'never stop, rm or restart');
});

test('one failure does not stop the others and is reported', async () => {
  const rows = [row('appcrane-db-postgres', 'db', 1024), row('appcrane-db-mariadb', 'db', 1024)];
  const docker = async (args) => {
    if (args[2] === 'appcrane-db-postgres') throw new Error('No such container');
    rows.find((x) => x.name === args[2]).shares = CPU_SHARES.db;
  };
  const out = await applyCpuWeights({ docker, measure: async () => fakeMeasure(rows)() });
  assert.deepEqual(out.applied.map((a) => a.name), ['appcrane-db-mariadb']);
  assert.deepEqual(out.failed, [{ name: 'appcrane-db-postgres', label: 'appcrane-db-postgres', error: 'No such container' }]);
  assert.deepEqual(out.remaining, ['appcrane-db-postgres']);
});

test('docker unreadable is an error, not an empty success', async () => {
  await assert.rejects(
    applyCpuWeights({ docker: async () => {}, measure: async () => ({ error: 'docker down', containers: [] }) }),
    (e) => e.code === 'DOCKER_UNAVAILABLE',
  );
});

test('the route is platform-admin only and the dashboard has the button', () => {
  const route = readFileSync(new URL('../server/routes/jobHealth.js', import.meta.url), 'utf8');
  assert.match(route, /router\.post\('\/server-capacity\/apply-cpu-weights', requireAuth, requirePlatformAdmin,/);
  const ui = readFileSync(new URL('../studio-web/src/pages/ServerCapacity.tsx', import.meta.url), 'utf8');
  assert.match(ui, /apply-cpu-weights/);
  assert.match(ui, /Apply CPU weights/);
});
