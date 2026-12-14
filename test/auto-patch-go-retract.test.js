// A Go version its author retracted (a retract directive in the go.mod of the
// module's latest version) is reported as withdrawn, like a deprecated npm
// version or a yanked crate, so the replacement pick skips it.
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { versionInfoFor, versionListFor, parseGoRetractions, retractionFor, compareGoSemver } from '../server/services/autoPatch/ecoRegistry.js';
import { pickReplacementVersion } from '../server/services/autoPatch/pickVersion.js';

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

const PROXY = 'https://proxy.golang.org/example.com/m';
const T = '2020-01-01T00:00:00Z';

/** A fake proxy: `list` lines, `mods` { version: go.mod text }, `latest` for @latest. */
function fakeProxy({ list, mods = {}, latest = null, failMod = false }) {
  const seen = [];
  globalThis.fetch = async (url) => {
    seen.push(url);
    const ok = (body, json = false) => new Response(json ? JSON.stringify(body) : body, { status: 200 });
    if (url === `${PROXY}/@v/list`) return ok(list.join('\n') + '\n');
    if (url === `${PROXY}/@latest`) return latest ? ok({ Version: latest, Time: T }, true) : new Response('', { status: 404 });
    let m = /@v\/(.+)\.info$/.exec(url);
    if (m) return ok({ Version: m[1], Time: T }, true);
    m = /@v\/(.+)\.mod$/.exec(url);
    if (m) {
      if (failMod) return new Response('boom', { status: 502 });
      return mods[m[1]] != null ? ok(mods[m[1]]) : new Response('', { status: 404 });
    }
    return new Response('', { status: 404 });
  };
  return seen;
}

test('parse: a single version with a same-line comment', () => {
  assert.deepEqual(parseGoRetractions('module example.com/m\n\ngo 1.21\n\nretract v1.0.0 // Published accidentally.\n'),
    [{ low: 'v1.0.0', high: 'v1.0.0', rationale: 'Published accidentally.' }]);
});

test('parse: a closed range with a comment above it', () => {
  assert.deepEqual(parseGoRetractions('module example.com/m\n\n// Data loss on write.\nretract [v1.2.0, v1.2.5]\n'),
    [{ low: 'v1.2.0', high: 'v1.2.5', rationale: 'Data loss on write.' }]);
});

test('parse: a block; the block comment applies to entries without their own, multi-line comments join', () => {
  const r = parseGoRetractions([
    'module example.com/m', '',
    '// Broken releases.',
    'retract (',
    '\tv1.0.0 // Published accidentally.',
    '\t[v1.1.0, v1.1.3]',
    '\t// Contains retractions only.',
    '\t// Second line.',
    '\tv1.1.4',
    ')',
    'require example.com/x v1.0.0',
  ].join('\n'));
  assert.deepEqual(r, [
    { low: 'v1.0.0', high: 'v1.0.0', rationale: 'Published accidentally.' },
    { low: 'v1.1.0', high: 'v1.1.3', rationale: 'Broken releases.' },
    { low: 'v1.1.4', high: 'v1.1.4', rationale: 'Contains retractions only.\nSecond line.' },
  ]);
});

test('parse: a comment separated by a blank line is not the rationale; no retract means none', () => {
  assert.deepEqual(parseGoRetractions('// unrelated\n\nretract v0.3.0\n'), [{ low: 'v0.3.0', high: 'v0.3.0', rationale: '' }]);
  assert.deepEqual(parseGoRetractions('module example.com/m\nrequire (\n\texample.com/retractor v1.0.0\n)\n'), []);
});

test('parse: an unreadable retraction is an error, not "nothing retracted"', () => {
  assert.throws(() => parseGoRetractions('retract [v1.0.0 v1.2.0]\n'), /cannot read the retraction/);
  assert.throws(() => parseGoRetractions('retract (\n\tv1.0.0\n'), /not closed/);
});

test('range bounds are inclusive and semantic (pre-release below its release)', () => {
  const r = [{ low: 'v0.0.0-0', high: 'v1.0.1', rationale: '' }];
  assert.ok(retractionFor(r, 'v0.0.0-20200101000000-abcdefabcdef'));
  assert.ok(retractionFor(r, '1.0.1'));
  assert.equal(retractionFor(r, '1.0.2'), null);
  assert.equal(compareGoSemver('v1.2.3-pre', 'v1.2.3'), -1);
  assert.equal(compareGoSemver('v1.10.0', 'v1.9.0'), 1);
});

test('versionInfoFor Go: a retracted version is withdrawn, with the rationale and the go.mod it came from', async () => {
  const seen = fakeProxy({ list: ['v1.0.0', 'v1.1.0', 'v1.2.0', 'v1.3.0-rc.1'], mods: { 'v1.2.0': 'module example.com/m\nretract v1.1.0 // Panics on start.\n' } });
  const r = await versionInfoFor('Go', 'example.com/m', '1.1.0');
  assert.equal(r.deprecated, 'retracted by its author in the go.mod of example.com/m@v1.2.0: "Panics on start."');
  assert.ok(seen.includes(`${PROXY}/@v/v1.2.0.mod`), 'retractions come from the highest release, not the pre-release');
});

test('versionInfoFor Go: a version no retraction covers is not withdrawn', async () => {
  fakeProxy({ list: ['v1.0.0', 'v1.1.0', 'v1.2.0'], mods: { 'v1.2.0': 'module example.com/m\nretract [v1.0.0, v1.0.9]\n' } });
  assert.equal((await versionInfoFor('Go', 'example.com/m', '1.1.0')).deprecated, null);
});

test('versionInfoFor Go: an empty list falls back to @latest', async () => {
  const seen = fakeProxy({ list: [], latest: 'v0.0.0-20240101000000-abcdefabcdef', mods: { 'v0.0.0-20240101000000-abcdefabcdef': 'module example.com/m\nretract v0.1.0\n' } });
  assert.match((await versionInfoFor('Go', 'example.com/m', '0.1.0')).deprecated, /retracted by its author/);
  assert.ok(seen.includes(`${PROXY}/@latest`));
});

test('versionInfoFor Go: when the latest go.mod cannot be read, the lookup fails (retried), never "not retracted"', async () => {
  fakeProxy({ list: ['v1.0.0', 'v1.2.0'], failMod: true });
  await assert.rejects(versionInfoFor('Go', 'example.com/m', '1.0.0'), (e) => /HTTP 502/.test(e.message) && !e.notPublished);
});

test('versionListFor Go: retracted candidates are marked, and the pick skips them and says why the fix was withdrawn', async () => {
  fakeProxy({
    list: ['v1.0.0', 'v1.1.0', 'v1.1.1', 'v1.1.2', 'v1.2.0'],
    mods: { 'v1.2.0': 'module example.com/m\nretract (\n\tv1.1.0 // Leaks memory.\n\t[v1.1.1, v1.1.1] // Same.\n)\n' },
  });
  const versions = await versionListFor('Go', 'example.com/m', { fixed: '1.1.0' });
  assert.deepEqual(versions.map((v) => [v.version, v.deprecated && v.deprecated.replace(/^.*: /, '')]), [
    ['1.1.1', '"Same."'], ['1.1.2', null], ['1.2.0', null],
  ]);
  const fixedInfo = await versionInfoFor('Go', 'example.com/m', '1.1.0');
  const pick = await pickReplacementVersion({
    name: 'example.com/m', fixed: '1.1.0', deprecated: fixedInfo.deprecated, versions,
    queryOsv: async () => ({ ok: true, findings: [] }), cooldownMs: 0, now: Date.now(), ecosystem: 'Go',
  });
  assert.equal(pick.ok, true);
  assert.equal(pick.version, '1.1.2');
  const none = await pickReplacementVersion({
    name: 'example.com/m', fixed: '1.1.0', deprecated: fixedInfo.deprecated, versions: versions.slice(0, 1),
    queryOsv: async () => ({ ok: true, findings: [] }), cooldownMs: 0, now: Date.now(), ecosystem: 'Go',
  });
  assert.equal(none.kind, 'person');
  assert.match(none.reason, /example\.com\/m@1\.1\.0 was withdrawn on Go \(retracted by its author in the go\.mod of example\.com\/m@v1\.2\.0: "Leaks memory\."\)/);
});

test('versionInfoFor Go: a +incompatible tag is not the retraction source while compatible versions exist', async () => {
  const seen = fakeProxy({ list: ['v1.14.0', 'v1.14.1', 'v2.0.3+incompatible'], mods: { 'v1.14.1': 'module example.com/m\nretract [v2.0.0+incompatible, v2.0.6+incompatible] // Accidental.\n', 'v2.0.3+incompatible': 'module example.com/m\n' } });
  assert.match((await versionInfoFor('Go', 'example.com/m', '2.0.3+incompatible')).deprecated, /m@v1\.14\.1: "Accidental\."/);
  assert.ok(!seen.includes(`${PROXY}/@v/v2.0.3+incompatible.mod`));
});

test('live: github.com/golang-jwt/jwt/v4 retracts v4.4.0 in its latest go.mod, not v4.4.1 (AUTO_PATCH_LIVE_REGISTRY=1)', { skip: process.env.AUTO_PATCH_LIVE_REGISTRY !== '1' && 'set AUTO_PATCH_LIVE_REGISTRY=1 to ask proxy.golang.org', timeout: 60_000 }, async () => {
  const bad = await versionInfoFor('Go', 'github.com/golang-jwt/jwt/v4', '4.4.0');
  assert.match(bad.deprecated, /^retracted by its author in the go\.mod of github\.com\/golang-jwt\/jwt\/v4@v4\.\d+\.\d+: ".*Claims interface/);
  const good = await versionInfoFor('Go', 'github.com/golang-jwt/jwt/v4', '4.4.1');
  assert.equal(good.deprecated, null);
  const grpc = await versionInfoFor('Go', 'google.golang.org/grpc', '1.74.1');
  assert.match(grpc.deprecated, /^retracted by its author/);
});
