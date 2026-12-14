import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';

// Tag selection for image auto-patch (services/autoPatch/imageTags.js): the
// rules in its header, against the real linuxserver/bookstack tag list (fetched
// from Docker Hub on 2026-12-14, test/fixtures/auto-patch/bookstack-tags.json)
// and synthetic lists; and the anonymous tag listing with a stubbed registry.

const T = await import('../server/services/autoPatch/imageTags.js');
const { UnsupportedRegistry } = await import('../server/services/autoPatch/runtimeRegistry.js');
const BOOKSTACK = JSON.parse(readFileSync(new URL('./fixtures/auto-patch/bookstack-tags.json', import.meta.url), 'utf8')).tags;

test('bookstack: each current tag moves to the newest tag of its own style', () => {
  assert.ok(BOOKSTACK.length > 3000);
  const table = [
    ['26.05.4', '26.12.20261208'],
    ['v26.05-ls12', 'v26.12-ls304'],
    ['version-v26.05.4', 'version-v26.09.3'],
    ['v24.05.4-ls150', 'v26.09.3-ls303'],
    ['26.09.3', '26.12.20261208'],
    ['26.12.20261208', null],
    ['v26.12-ls304', null],
    ['latest', null],
    ['amd64-26.05.4', null],
  ];
  for (const [cur, want] of table) assert.equal(T.pickNewerTag(cur, BOOKSTACK)?.tag ?? null, want, cur);
});

test('bookstack: 26.05.4 never moves to an ls, version- or architecture tag', () => {
  for (const t of ['v26.12-ls304', 'version-v26.12', 'amd64-26.09.3', 'arm64v8-26.09.3', 'latest']) {
    assert.ok(T.refuseCandidate('26.05.4', t), t);
  }
});

test('semantic versions stay in their major; 0.x stays in its minor', () => {
  assert.equal(T.pickNewerTag('16.4', ['16.4', '16.6', '17.0', '17.2'])?.tag, '16.6');
  assert.equal(T.pickNewerTag('16', ['16', '17', '18']), null);
  assert.equal(T.pickNewerTag('1.9.9', ['1.10.0', '2.0.0', '1.9.10'])?.tag, '1.10.0');
  assert.equal(T.pickNewerTag('0.31.4', ['0.31.9', '0.32.0', '1.0.0'])?.tag, '0.31.9');
  assert.equal(T.pickNewerTag('16.4-alpine', ['16.6-alpine', '16.6', '16.7-bookworm'])?.tag, '16.6-alpine');
});

test('calendar versions may move to any newer one', () => {
  assert.equal(T.pickNewerTag('24.05.1', ['25.01.0', '26.09.3', '26.09.2'])?.tag, '26.09.3');
  assert.equal(T.pickNewerTag('2024.10.1', ['2025.03.0', '2026.01.2'])?.tag, '2026.01.2');
  assert.equal(T.isCalendar('20261208'), true);
  assert.equal(T.isCalendar('16.4'), false);
  assert.equal(T.isCalendar('16.10', ['16.9', '16.11', '17.1']), false, 'postgres never writes a leading zero');
  assert.equal(T.isCalendar('24.05.1'), true);
  assert.equal(T.isCalendar('26.12.1', ['26.05.4']), true, 'the family writes the month with a leading zero');
  assert.equal(T.isCalendar('26.12.1'), false, 'alone, 26.12 could be a major and a minor');
  assert.equal(T.isCalendar('24.13.1'), false, 'no month 13');
  assert.equal(T.pickNewerTag('16.10', ['16.9', '16.11', '17.1'])?.tag, '16.11');
});

test('moving and pre-release words are never picked unless the current tag has them', () => {
  assert.equal(T.pickNewerTag('1.2.3', ['1.2.4-rc1', '1.2.4-beta', '1.3.0-nightly'])?.tag ?? null, null);
  assert.equal(T.pickNewerTag('1.2.3-rc1', ['1.2.3-rc2', '1.2.4'])?.tag, '1.2.3-rc2');
  assert.equal(T.pickNewerTag('stable', ['stable', '1.0']), null, 'no digits: nothing to order by');
});

test('withTag swaps the tag and keeps the registry and repository', () => {
  assert.equal(T.withTag('linuxserver/bookstack:26.05.4', '26.09.3'), 'linuxserver/bookstack:26.09.3');
  assert.equal(T.withTag('lscr.io/linuxserver/bookstack:26.05.4', '26.09.3'), 'lscr.io/linuxserver/bookstack:26.09.3');
  assert.equal(T.withTag('localhost:5000/a/b:1@sha256:00', '2'), 'localhost:5000/a/b:2');
});

const publicLookup = async () => [{ address: '140.82.112.33', family: 4 }];
const res = (status, body, headers = {}) => ({
  status, ok: status >= 200 && status < 300,
  headers: { get: (n) => headers[String(n).toLowerCase()] ?? null },
  json: async () => body,
});

test('listTags: bearer challenge, anonymous token, Link pages followed on the same origin only', async () => {
  const seen = [];
  const fetchFn = async (url, init = {}) => {
    seen.push([url, init.headers?.Authorization || null]);
    const u = new URL(url);
    if (u.host === 'ghcr.io' && u.pathname === '/token') {
      assert.equal(u.searchParams.get('scope'), 'repository:linuxserver/bookstack:pull');
      return res(200, { token: 'tkn' });
    }
    if (!init.headers?.Authorization) return res(401, {}, { 'www-authenticate': 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:linuxserver/bookstack:pull"' });
    if (!u.searchParams.get('last')) return res(200, { tags: ['26.05.4', '26.09.3'] }, { link: '</v2/linuxserver/bookstack/tags/list?last=26.09.3&n=1000>; rel="next"' });
    if (u.searchParams.get('last') === '26.09.3') return res(200, { tags: ['v26.12-ls304'] }, { link: '<https://evil.example/v2/x/tags/list?last=z>; rel="next"' });
    throw new Error(`unexpected ${url}`);
  };
  const tags = await T.listTags('ghcr.io/linuxserver/bookstack:26.05.4', { fetchFn, lookup: publicLookup });
  assert.deepEqual(tags, ['26.05.4', '26.09.3', 'v26.12-ls304']);
  assert.ok(!seen.some(([u]) => u.includes('evil.example')), 'a next link on another origin is not followed');
  assert.equal(seen.filter(([, a]) => a === 'Bearer tkn').length, 2);
});

test('listTags: Docker Hub goes to registry-1.docker.io; a private address or Basic auth is refused', async () => {
  const urls = [];
  const hub = async (url, init = {}) => {
    urls.push(url);
    if (url.startsWith('https://auth.docker.io/')) return res(200, { token: 't' });
    if (!init.headers?.Authorization) return res(401, {}, { 'www-authenticate': 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"' });
    return res(200, { tags: ['1', '2'] });
  };
  assert.deepEqual(await T.listTags('postgres:16', { fetchFn: hub, lookup: publicLookup }), ['1', '2']);
  assert.equal(urls[0], 'https://registry-1.docker.io/v2/library/postgres/tags/list?n=1000');

  await assert.rejects(T.listTags('internal.example/a/b:1', { fetchFn: hub, lookup: async () => [{ address: '10.0.0.5', family: 4 }] }), UnsupportedRegistry);
  const basic = async () => res(401, {}, { 'www-authenticate': 'Basic realm="x"' });
  await assert.rejects(T.listTags('quay.io/a/b:1', { fetchFn: basic, lookup: publicLookup }), UnsupportedRegistry);
});

test('live: Docker Hub lists linuxserver/bookstack and 26.05.4 has a newer tag', { skip: process.env.AUTO_PATCH_LIVE_REGISTRY !== '1' }, async () => {
  const tags = await T.listTags('linuxserver/bookstack:26.05.4');
  assert.ok(tags.length > 3000, `${tags.length} tags`);
  const pick = T.pickNewerTag('26.05.4', tags);
  assert.ok(pick, 'a newer tag in the same style');
  assert.match(pick.tag, /^26\.\d{2}\.(\d{1,4}|20\d{6})$/);
  const ghcr = await T.listTags('lscr.io/linuxserver/bookstack:26.05.4');
  assert.ok(ghcr.includes('26.05.4'), 'lscr.io (ghcr.io) pages through to the old tags');
});

test('calendar: a dated release (YYYYMMDD in the patch place) is patch 0 of its month (rule 6)', () => {
  const tags = ['26.05.4', '26.09.3', '26.12.20261208', 'v26.12-ls304', 'latest'];
  assert.equal(T.pickNewerTag('26.09.3', tags)?.tag, '26.12.20261208');
  assert.equal(T.pickNewerTag('26.05.4', tags)?.tag, '26.12.20261208');
  assert.equal(T.pickNewerTag('26.12.20261208', [...tags, '26.12.1'])?.tag, '26.12.1', 'a patch beats the dated release');
  assert.equal(T.pickNewerTag('26.12.20261208', tags), null);
  assert.equal(T.pickNewerTag('26.12.1', [...tags, '26.12.20261220']), null, 'a later date is still patch 0, older than patch 1');
  assert.equal(T.pickNewerTag('26.12.20261208', [...tags, '26.12.20261220'])?.tag, '26.12.20261220', 'the date breaks ties');
  assert.equal(T.isCalendar('26.12.20261208', ['26.05.4']), true);
  assert.equal(T.pickNewerTag('26.09.3', ['26.09.3', '26.12.99999999']), null, 'not a date: a long build stamp stays a different style');
  assert.equal(T.pickNewerTag('16.4', ['16.4', '16.20261208']), null, 'semantic versions get no date rule');
});

test('bookstack fixture: 26.09.3 moves to the dated 26.12 release', () => {
  assert.equal(T.pickNewerTag('26.09.3', BOOKSTACK)?.tag, '26.12.20261208');
});
