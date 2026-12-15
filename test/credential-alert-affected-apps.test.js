import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// A platform admin got "GitHub service account credential is FAILING" and could
// not tell which apps it broke. Every credential mail now names its blast
// radius: the managed apps on GitHub (service account), the apps attached to an
// installation (GitHub App), or "all email" (Graph). The service-account list
// and the probe's skip decision come from one function, so the probe can never
// run (and mail) for a set of apps the mail does not name, or the reverse.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-credaffected-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.example.test';
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const C = await import('../server/services/credentialChecker.js');
const { getNextSlot } = await import('../server/services/portAllocator.js');
const { PROBES, buildFailureAlert, buildRecoveryAlert } = C;

const SA = PROBES.find((p) => p.name === 'GitHub service account');
const APP = PROBES.find((p) => p.name === 'GitHub App');
const GRAPH = PROBES.find((p) => p.name === 'Microsoft Graph (email)');
const NOW = Date.UTC(2026, 11, 14, 9, 0, 0);
const db = getDb();

function addApp(slug, { name = slug, source = 'managed', backend = null, github = null } = {}) {
  const id = db.prepare('INSERT INTO apps (name, slug, slot, source_type, repo_backend, github_url) VALUES (?,?,?,?,?,?)')
    .run(name, slug, getNextSlot(db), source, backend, github).lastInsertRowid;
  return id;
}

beforeEach(() => {
  db.prepare('DELETE FROM app_github_installations').run();
  db.prepare('DELETE FROM apps').run();
});

test('service-account failure names the managed apps on GitHub, and only them', () => {
  addApp('zeta-gh', { name: 'Zeta Portal', github: 'https://github.com/secret-org/AMC_zeta-gh' });
  addApp('alpha-gh');
  addApp('local-one', { backend: 'local' });
  addApp('connected', { source: 'github', github: 'https://github.com/o/connected' });

  const { subject, body } = buildFailureAlert(SA, { ok: false, error: 'GitHub API 401: Bad credentials' }, NOW);
  assert.equal(subject, '[AppCrane: crane.example.test] GitHub service account credential is FAILING');
  assert.match(body, /Affected apps \(2\): alpha-gh, zeta-gh \(Zeta Portal\)\./);
  assert.match(body, /Deploys and pushes for these fail until the credential is fixed\. Other apps are not affected\./);
  assert.doesNotMatch(body, /local-one|connected/);
  assert.doesNotMatch(body, /github\.com|secret-org/, 'repo URL leaked into the mail');
  // existing lines kept
  assert.match(body, /stopped working/);
  assert.match(body, /expired, was rotated, or was revoked/);
});

test('an unclassifiable repo_backend row is listed as affected', () => {
  addApp('weird-marker', { backend: 'svn' });
  addApp('fine-local', { backend: 'local' });
  assert.deepEqual(C.githubBackedManagedApps().map((a) => a.slug), ['weird-marker']);
  const { body } = buildFailureAlert(SA, { ok: false, error: 'GitHub API 401' }, NOW);
  assert.match(body, /Affected apps \(1\): weird-marker\./);
});

test('the list is capped at 20 with "and N more", sorted by slug', () => {
  for (let i = 25; i >= 1; i--) addApp(`app-${String(i).padStart(2, '0')}`);
  const { body } = buildFailureAlert(SA, { ok: false, error: 'GitHub API 401' }, NOW);
  const line = body.split('\n').find((l) => l.startsWith('Affected apps'));
  assert.equal(line, `Affected apps (25): ${Array.from({ length: 20 }, (_, i) => `app-${String(i + 1).padStart(2, '0')}`).join(', ')}, and 5 more.`);
  assert.equal(C.AFFECTED_APPS_CAP, 20);
});

test('the UNREACHABLE variant carries the same list', () => {
  addApp('beta-gh', { name: 'Beta' });
  const { subject, body } = buildFailureAlert(SA, { ok: false, error: 'fetch failed' }, NOW);
  assert.match(subject, /GitHub service account is UNREACHABLE$/);
  assert.match(body, /Affected apps \(1\): beta-gh \(Beta\)\./);
  assert.match(body, /could not reach GitHub service account/);
});

test('the RECOVERED mail names the same apps and says they work again', () => {
  addApp('beta-gh');
  const { subject, body } = buildRecoveryAlert(SA, NOW);
  assert.equal(subject, '[AppCrane: crane.example.test] GitHub service account credential RECOVERED');
  assert.match(body, /Affected apps \(1\): beta-gh\./);
  assert.match(body, /Deploys and pushes for these work again\./);
  assert.doesNotMatch(body, /fail until/);
});

test('skip decision and mail list share one source: no GitHub-backed app means no probe, so no mail', async () => {
  addApp('only-local', { backend: 'local' });
  assert.deepEqual(C.githubBackedManagedApps(), []);
  assert.equal(C.hasGithubBackedManagedApp(), false);
  assert.deepEqual(await SA.run(), { ok: true, skipped: true });

  db.prepare("DELETE FROM settings WHERE key = 'credcheck_state'").run();
  await C.runCredentialCheckOnce([SA]);
  const state = JSON.parse(db.prepare("SELECT value FROM settings WHERE key = 'credcheck_state'").get().value);
  assert.equal(state[SA.name], undefined, 'skipped probe must leave no failing state, so nothing is mailed');

  // Every app the mail would list flips the skip decision, and vice versa.
  for (const [slug, opts] of [['m-null', {}], ['m-odd', { backend: 'svn' }]]) {
    db.prepare('DELETE FROM apps').run();
    addApp(slug, opts);
    assert.deepEqual(C.githubBackedManagedApps().map((a) => a.slug), [slug]);
    assert.equal(C.hasGithubBackedManagedApp(), true, `${slug} is listed but the probe would skip`);
  }
});

test('GitHub App failure names the apps attached to an installation', () => {
  const a = addApp('conn-app', { source: 'github', name: 'Connected App', github: 'https://github.com/o/conn-app' });
  const b = addApp('mgd-gh', { github: 'https://github.com/o/AMC_mgd-gh' });
  addApp('not-attached', { source: 'github', github: 'https://github.com/o/na' });
  const ins = db.prepare('INSERT INTO app_github_installations (app_id, slug, installation_id, repo_full_name) VALUES (?,?,?,?)');
  ins.run(a, 'conn-app', 111, 'o/conn-app');
  ins.run(b, 'mgd-gh', 111, 'o/AMC_mgd-gh');

  const { subject, body } = buildFailureAlert(APP, { ok: false, error: 'GitHub API 401: A JSON web token could not be decoded' }, NOW);
  assert.equal(subject, '[AppCrane: crane.example.test] GitHub App credential is FAILING');
  assert.match(body, /Affected apps \(2\): conn-app \(Connected App\), mgd-gh\./);
  assert.match(body, /attached to a GitHub App installation/);
  assert.doesNotMatch(body, /not-attached|o\/conn-app|github\.com|111/);

  const rec = buildRecoveryAlert(APP, NOW);
  assert.match(rec.body, /Affected apps \(2\): conn-app \(Connected App\), mgd-gh\./);
  assert.match(rec.body, /Clones, deploys and pulls for these work again\./);
});

test('Graph failure says it affects all email, with no app list', () => {
  addApp('some-gh');
  const { body } = buildFailureAlert(GRAPH, { ok: false, error: 'AADSTS7000222: client secret expired' }, NOW);
  assert.match(body, /Affected: all email AppCrane sends/);
  assert.doesNotMatch(body, /Affected apps|some-gh/);
});

test('a caller holding a bare {name, fix, href} probe still gets the list', () => {
  addApp('bare-gh');
  const bare = { name: 'GitHub service account', fix: 'Settings → GitHub', href: '/settings#github' };
  assert.match(buildFailureAlert(bare, { error: 'GitHub API 401' }, NOW).body, /Affected apps \(1\): bare-gh\./);
});

test('no affected app: the mail says none in words, not "(0): none"', () => {
  addApp('local-only', { backend: 'local' });
  const app = buildFailureAlert(APP, { ok: false, error: 'GitHub API 401' }, NOW);
  assert.match(app.body, /Affected apps: none\. No app is attached to a GitHub App installation\./);
  assert.doesNotMatch(app.body, /\(0\)/);
  const sa = buildFailureAlert(SA, { ok: false, error: 'GitHub API 401' }, NOW);
  assert.match(sa.body, /Affected apps: none\. No managed app keeps its repository on GitHub/);
  assert.doesNotMatch(sa.body, /\(0\)/);
});
