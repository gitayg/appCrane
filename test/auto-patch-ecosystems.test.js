import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// Auto-patch for Go, crates.io and PyPI: the per-ecosystem edits and checks,
// then the worker end to end with docker, git, the registries and the deployer
// replaced by recording stubs (as in auto-patch-worker.test.js).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-auto-patch-eco-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.BASE_URL = 'http://crane.test';
delete process.env.CRANE_DOMAIN;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { openVulnRequests } = await import('../server/services/vulnRequests.js');
const W = await import('../server/services/autoPatch/worker.js');
const GO = await import('../server/services/autoPatch/goBump.js');
const CARGO = await import('../server/services/autoPatch/cargoBump.js');
const PY = await import('../server/services/autoPatch/pyBump.js');
const PLAN = await import('../server/services/autoPatch/ecosystemPlan.js');
const EG = await import('../server/services/autoPatch/helperEgress.js');
const { MANIFESTS } = await import('../server/services/ecosystems.js');

// --- Go ---------------------------------------------------------------------------

const GOMOD = `module example.com/app

go 1.22

require (
\tgolang.org/x/net v0.10.0
\tgolang.org/x/text v0.9.0
)
`;
const GOSUM = `golang.org/x/net v0.10.0 h1:X2//UzNDwYmtCLn7To6G58Wr6f5ahEAQgKNzv9Y951M=
golang.org/x/net v0.10.0/go.mod h1:0qNGK6F8kojg2nk9dLZ2mShWaEBan6FAoqfSigmmuDg=
golang.org/x/text v0.9.0 h1:2sjJmO8cDvYveuX97RDLsxlyUxLl+GHoLxBiRdHllBE=
golang.org/x/text v0.9.0/go.mod h1:e1OnstbJyHTd6l/uOt8jFFHp6TRDWZR/bV3emEE/zU8=
`;
// What `go get golang.org/x/net@v0.17.0` wrote on these two files (go 1.27, measured).
const GOMOD_AFTER = GOMOD.replace('net v0.10.0', 'net v0.17.0').replace('text v0.9.0', 'text v0.13.0');
const GOSUM_AFTER = `golang.org/x/net v0.10.0 h1:X2//UzNDwYmtCLn7To6G58Wr6f5ahEAQgKNzv9Y951M=
golang.org/x/net v0.10.0/go.mod h1:0qNGK6F8kojg2nk9dLZ2mShWaEBan6FAoqfSigmmuDg=
golang.org/x/net v0.17.0 h1:pVaXccu2ozPjCXewfr1S7xza/zcXTity9cCdXQYSjIM=
golang.org/x/net v0.17.0/go.mod h1:NxSsAGuq816PNPmqtQdLE42eU2Fs7NoRIZrHJAlaCOE=
golang.org/x/text v0.9.0 h1:2sjJmO8cDvYveuX97RDLsxlyUxLl+GHoLxBiRdHllBE=
golang.org/x/text v0.9.0/go.mod h1:e1OnstbJyHTd6l/uOt8jFFHp6TRDWZR/bV3emEE/zU8=
golang.org/x/text v0.13.0 h1:ablQoSUd0tRdKxZewP80B+BaqeKJuVhuRxj/dkrun3k=
golang.org/x/text v0.13.0/go.mod h1:TvPlkZtksWOMsz7fbANvkp4WM8x/WCo/om8BMLbz+aE=
`;
const goSumParse = (text) => MANIFESTS.find((m) => m.file === 'go.sum').parse(text, 'Go').map((p) => `${p.name} ${p.version}`).sort();

test('go: the bump prunes the old module-zip lines, so the scan no longer reads the old versions; go.mod hashes stay', async () => {
  const r = await PLAN.bumpProjects({
    ecosystem: 'Go', name: 'golang.org/x/net', from: 'v0.10.0', to: 'v0.17.0', admit: async () => {},
    runGoBump: async () => ({ goMod: GOMOD_AFTER, goSum: GOSUM_AFTER }),
    projects: [{ goModPath: 'go.mod', goSumPath: 'go.sum', goMod: GOMOD, goSum: GOSUM }],
  });
  assert.ok(r.ok, r.reason);
  assert.deepEqual(r.files.map((f) => f.path), ['go.mod', 'go.sum']);
  const sum = r.files[1].content;
  assert.deepEqual(goSumParse(sum), ['golang.org/x/net v0.17.0', 'golang.org/x/text v0.13.0']);
  assert.match(sum, /golang\.org\/x\/net v0\.10\.0\/go\.mod/);
  assert.deepEqual(r.moved, [{ module: 'golang.org/x/text', from: 'v0.9.0', to: 'v0.13.0' }]);
  assert.equal(PLAN.describeMoved(r.moved), 'golang.org/x/text v0.9.0 -> v0.13.0');
});

test('go: verify refuses a changed go directive, a dropped or downgraded requirement, and a stray go.sum line', () => {
  const v = (goMod, goSum = GO.pruneGoSum(GOSUM_AFTER, [{ module: 'golang.org/x/net', version: 'v0.10.0' }, { module: 'golang.org/x/text', version: 'v0.9.0' }])) =>
    GO.verifyGoBump({ before: { goMod: GOMOD, goSum: GOSUM }, after: { goMod, goSum }, module: 'golang.org/x/net', fromVersion: 'v0.10.0', toVersion: 'v0.17.0' });
  assert.ok(v(GOMOD_AFTER).ok, v(GOMOD_AFTER).problems.join('; '));
  assert.match(v(GOMOD_AFTER.replace('go 1.22', 'go 1.25')).problems.join(), /outside its require lines/);
  assert.match(v(GOMOD_AFTER.replace('\tgolang.org/x/text v0.13.0\n', '')).problems.join(), /dropped the requirement golang\.org\/x\/text/);
  assert.match(v(GOMOD_AFTER.replace('text v0.13.0', 'text v0.8.0')).problems.join(), /not up/);
  assert.match(v(GOMOD_AFTER, GOSUM_AFTER).problems.join(), /still holds golang\.org\/x\/net v0\.10\.0/);
  assert.match(v(GOMOD_AFTER, GOSUM_AFTER.replace(/^golang.org\/x\/net v0.10.0 h1.*\n/m, '').replace(/^golang.org\/x\/text v0.9.0 h1.*\n/m, '') + 'evil.example/m v1.0.0 h1:x=\n').problems.join(), /gained evil\.example\/m v1\.0\.0/);
});

test('go: a replace of the target, a local-path replace, and a module only in go.sum go to a person', () => {
  const ref = (text) => GO.goModRefusal(GO.parseGoMod(text), 'golang.org/x/net', 'go.mod');
  assert.equal(ref(GOMOD), null);
  assert.match(ref(`${GOMOD}\nreplace golang.org/x/net => golang.org/x/net v0.9.0\n`), /replaces golang\.org\/x\/net/);
  assert.match(ref(`${GOMOD}\nreplace example.com/lib => ../lib\n`), /local path \.\.\/lib/);
  assert.match(ref(GOMOD.replace('\tgolang.org/x/net v0.10.0\n', '')), /not required by go\.mod/);
});

test('go: the helper argv stays confined (no host network, the Go proxy only, no toolchain download)', () => {
  const args = GO.goHelperArgs({ workDir: '/data/tmp/x', module: 'golang.org/x/net', version: 'v0.17.0', containerName: 'c', network: 'appcrane-auto-patch-internal', proxyUrl: 'http://p:3128' });
  for (const a of ['--read-only', '--cap-drop', 'no-new-privileges', 'GOPROXY=https://proxy.golang.org', 'GOTOOLCHAIN=local', 'GOSUMDB=sum.golang.org', 'HTTPS_PROXY=http://p:3128']) assert.ok(args.includes(a), a);
  assert.equal(args[args.indexOf('--network') + 1], 'appcrane-auto-patch-internal');
  assert.match(args[args.indexOf('--entrypoint') + 2], /^golang:1\.27-bookworm@sha256:[0-9a-f]{64}$/);
  assert.throws(() => GO.goHelperArgs({ workDir: '/x', module: 'a;rm', version: 'v1.0.0', containerName: 'c', network: 'n', proxyUrl: 'http://p:1' }), /refusing/);
  assert.throws(() => GO.goHelperArgs({ workDir: '/x', module: 'a/b', version: '1.0.0', containerName: 'c', network: 'n', proxyUrl: 'http://p:1' }), /refusing/);
});

test('egress: the helper proxy is egress.js\'s argv with only the allow list swapped', () => {
  const args = EG.helperProxyArgs({ name: 'p', sourceDir: '/s', allow: EG.GO_EGRESS });
  assert.ok(args.includes('APPCRANE_EGRESS_ALLOW=proxy.golang.org:443,sum.golang.org:443'));
  assert.ok(!args.some((a) => /registry\.npmjs\.org/.test(a)));
  assert.throws(() => EG.helperProxyArgs({ name: 'p', sourceDir: '/s', allow: ['*'] }), /refusing/);
});

// --- crates.io --------------------------------------------------------------------

const lockBlock = (name, version, deps = []) => `[[package]]
name = "${name}"
version = "${version}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "${'0'.repeat(64)}"${deps.length ? `\ndependencies = [\n${deps.map((d) => ` "${d}",`).join('\n')}\n]` : ''}
`;
const CARGO_LOCK = (smallvec) => `# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "smallvec",
]

${lockBlock('smallvec', smallvec)}`;
const CARGO_TOML = (req) => `[package]
name = "app"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "tool"

[dependencies]
smallvec = { version = "${req}", features = ["union"] }
`;

test('cargo: requirementAllows reads caret, tilde, exact and comparison requirements', () => {
  const cases = [['1.6', '1.6.1', true], ['1.6', '2.0.0', false], ['^0.3.1', '0.3.9', true], ['^0.3.1', '0.4.0', false], ['~1.6.0', '1.6.5', true], ['~1.6.0', '1.7.0', false],
    ['=1.6.0', '1.6.1', false], ['>=1.2, <1.7', '1.6.1', true], ['>=1.2, <1.6', '1.6.1', false], ['*', '9.9.9', true], ['0.0.3', '0.0.4', false]];
  for (const [req, v, want] of cases) assert.equal(CARGO.requirementAllows(req, v), want, `${req} ${v}`);
  assert.equal(CARGO.requirementAllows('git-ish nonsense', '1.0.0'), null);
});

test('cargo: verify accepts the target moving and listed crates.io moves, refuses a header change and a non-crates.io package', () => {
  const ok = CARGO.verifyCargoBump({ before: CARGO_LOCK('1.6.0'), after: CARGO_LOCK('1.6.1') + '\n' + lockBlock('new-dep', '0.4.19'), name: 'smallvec', fromVersion: '1.6.0', toVersion: '1.6.1' });
  assert.ok(ok.ok, ok.problems.join('; '));
  assert.deepEqual(ok.moved, [{ module: 'smallvec', from: '1.6.0', to: '1.6.1' }, { module: 'new-dep', from: null, to: '0.4.19' }]);
  assert.match(CARGO.verifyCargoBump({ before: CARGO_LOCK('1.6.0'), after: CARGO_LOCK('1.6.1').replace('version = 4', 'version = 3'), name: 'smallvec', fromVersion: '1.6.0', toVersion: '1.6.1' }).problems.join(), /header/);
  const git = CARGO_LOCK('1.6.1') + '\n[[package]]\nname = "x"\nversion = "1.0.0"\nsource = "git+https://example.com/x#abc"\n';
  assert.match(CARGO.verifyCargoBump({ before: CARGO_LOCK('1.6.0'), after: git, name: 'smallvec', fromVersion: '1.6.0', toVersion: '1.6.1' }).problems.join(), /appeared from git\+/);
  assert.match(CARGO.verifyCargoBump({ before: CARGO_LOCK('1.6.0'), after: CARGO_LOCK('1.6.0'), name: 'smallvec', fromVersion: '1.6.0', toVersion: '1.6.1' }).problems.join(), /still in Cargo\.lock/);
});

test('cargo: stubs every target cargo would look for, refuses workspaces, path and git dependencies', () => {
  assert.deepEqual(CARGO.stubTargets(CARGO.parseCargoToml(CARGO_TOML('1.6'))).sort(), ['src/bin/tool.rs', 'src/lib.rs', 'src/main.rs']);
  assert.equal(CARGO.cargoTomlRefusal(CARGO.parseCargoToml(CARGO_TOML('1.6')), 'Cargo.toml'), null);
  assert.match(CARGO.cargoTomlRefusal(CARGO.parseCargoToml(`${CARGO_TOML('1.6')}\n[workspace]\nmembers = ["a"]\n`), 'Cargo.toml'), /workspace/);
  assert.match(CARGO.cargoTomlRefusal(CARGO.parseCargoToml(`${CARGO_TOML('1.6')}lib = { path = "../lib" }\n`), 'Cargo.toml'), /local path/);
  assert.match(CARGO.cargoTomlRefusal(CARGO.parseCargoToml(`${CARGO_TOML('1.6')}\n[dependencies.x]\ngit = "https://example.com/x"\n`), 'Cargo.toml'), /from git/);
  assert.throws(() => CARGO.stubTargets(CARGO.parseCargoToml('[lib]\npath = "../../etc/x.rs"\n')), /will not create/);
});

// --- PyPI -------------------------------------------------------------------------

test('pypi: the pin is edited in place, PEP 503 names match, everything else is byte for byte', () => {
  const before = '# deps\r\nDjango==4.2.0  # web\r\nrequests>=2\r\nPyYAML[extra] == 5.3 ; python_version >= "3.8"\r\n';
  const after = PY.bumpRequirements(before, 'pyyaml', '5.3', '5.4');
  assert.equal(after, before.replace('== 5.3', '== 5.4'));
  assert.ok(PY.verifyRequirementsBump({ before, after, name: 'pyyaml', fromVersion: '5.3', toVersion: '5.4' }).ok);
  assert.equal(PY.bumpRequirements(before, 'django', '4.2.0', '4.2.1'), before.replace('Django==4.2.0', 'Django==4.2.1'));
});

test('pypi: --hash pins and a poetry.lock locking the same version go to a person', async () => {
  const files = {
    'requirements.txt': 'django==4.2.0 \\\n    --hash=sha256:abc\n',
  };
  const io = (f) => ({ read: async (p) => (p in f ? f[p] : null), list: async (dir) => (dir ? null : Object.keys(f).filter((k) => !k.includes('/')).map((name) => ({ name, isFile: true, isDirectory: false }))) });
  let r = await PY.lockingRequirements({ ...io(files), name: 'django', version: '4.2.0' });
  assert.equal(r.ok, false);
  assert.match(r.reason, /pins with --hash/);
  const poetry = '[[package]]\nname = "django"\nversion = "4.2.0"\n';
  r = await PY.lockingRequirements({ ...io({ 'requirements.txt': 'django==4.2.0\n', 'poetry.lock': poetry }), name: 'django', version: '4.2.0' });
  assert.match(r.reason, /poetry\.lock locks django 4\.2\.0/);
  r = await PY.lockingRequirements({ ...io({ 'requirements.txt': 'django>=4.2\n' }), name: 'django', version: '4.2.0' });
  assert.match(r.reason, /not pinned in any requirements\.txt/);
});

test('an ecosystem auto-patch does not handle names the ones it does', () => {
  assert.equal(PLAN.unsupportedEcosystem('Go'), null);
  assert.match(PLAN.unsupportedEcosystem('Packagist'), /^Packagist \(composer\.lock\) dependencies are not auto-patched; npm \(package-lock\.json\), Go \(go\.mod and go\.sum\), crates\.io \(Cargo\.lock\), PyPI \(requirements\.txt pins\) are\.$/);
});

// --- the worker, end to end ------------------------------------------------------------

const H = 3600_000;
const TIP = 'a'.repeat(40);
const BUMP = 'b'.repeat(40);
const REVERT = 'c'.repeat(40);
const ownerId = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Olga','olga@acme.test','user',1,'h1','human')").run().lastInsertRowid);
const appId = Number(db.prepare(`INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES ('eco','eco',960,'managed','local','main')`).run().lastInsertRowid);
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, ownerId);
const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);

const repoFiles = {};
const notFound = () => Object.assign(new Error('nope'), { code: 'FILE_NOT_FOUND' });
function listDir(dir) {
  const pre = dir ? `${dir}/` : '';
  const out = new Map();
  for (const path of Object.keys(repoFiles)) {
    if (!path.startsWith(pre)) continue;
    const [name, ...rest] = path.slice(pre.length).split('/');
    out.set(name, { name, isFile: rest.length === 0, isDirectory: rest.length > 0 });
  }
  if (dir && !out.size) throw notFound();
  return [...out.values()];
}

let S, calls;
function reset() {
  for (const k of Object.keys(repoFiles)) delete repoFiles[k];
  for (const t of ['auto_patch_runs', 'enhancement_comments', 'enhancement_requests', 'app_vuln_scans', 'audit_log', 'events', 'email_queue', 'deployments', 'health_state', 'app_auto_patch']) db.prepare(`DELETE FROM ${t}`).run();
  db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, finished_at) VALUES (?, 'production', 'live', ?, datetime('now', '-1 day'))`).run(app.id, TIP.slice(0, 8));
  S = { now: Date.parse('2026-12-13T12:00:00Z'), go: null, cargo: null, npm: null };
  calls = { push: [], go: [], cargo: [], npm: [], osv: [], info: [], promote: 0, admit: [] };
  W._setAutoPatchDepsForTests({
    now: () => S.now, pollMs: 1, healthSettleMs: 0, deployTimeoutMs: 2000,
    fetchAdvisories: async (ids) => ({ records: new Map(ids.map((i) => [i, { id: i, summary: 'Remote code execution', database_specific: { severity: 'CRITICAL', cwe_ids: ['CWE-94'] } }])), failures: new Map() }),
    queryOsv: async (pkgs) => { calls.osv.push(pkgs); return { ok: true, findings: [] }; },
    versionInfo: async (name, version, eco) => { calls.info.push([name, version, eco]); return { published: new Date(S.now - 48 * H), deprecated: null }; },
    versionList: async () => [],
    productionBaseline: async () => ({ ok: true, scan_id: 1, findings: [] }),
    branchHead: async () => TIP,
    readFile: async (_a, path) => { if (path in repoFiles) return { content: repoFiles[path] }; throw notFound(); },
    listDir: async (_a, dir) => listDir(dir),
    runBump: async (a) => { calls.npm.push(a); return S.npm(a); },
    runGoBump: async (a) => { calls.go.push(a); return S.go(a); },
    runCargoBump: async (a) => { calls.cargo.push(a); return S.cargo(a); },
    push: async (_a, files, opts) => { calls.push.push({ files: files.map((f) => f.path), contents: files.map((f) => f.content), opts }); return { commit: { sha: calls.push.length === 1 ? BUMP : REVERT } }; },
    deployApp: async (id) => {
      db.prepare("UPDATE deployments SET status = 'live', commit_hash = ?, finished_at = datetime('now') WHERE id = ?").run(BUMP.slice(0, 8), id);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'sandbox', 0, datetime('now'))").run(app.id);
    },
    runReleaseCheck: async () => ({ id: 77, blocked: false, result: 'pass', checks: [] }),
    promoteApp: async (a) => {
      calls.promote++;
      const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, finished_at) VALUES (?, 'production', 'live', ?, datetime('now', '-1 minute'))`).run(a.id, BUMP.slice(0, 8)).lastInsertRowid);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'production', 0, datetime('now', '+1 minute'))").run(a.id);
      return { deployment_id: id };
    },
    rollbackApp: async () => ({ deployment_id: 999, rollback_to: 1 }),
    admitHelper: async (ctx) => { calls.admit.push(ctx.memoryMb); return { allowed: true }; },
    refuseDeployForMemory: async () => {},
    assessRisk: async () => ({ at_risk: false }),
    coderState: async () => ({ live: false }),
    restoreInProgress: async () => false,
    dualApprovalOn: async () => false,
    resolveCommit: async (_s, h) => [TIP, BUMP, REVERT].find((o) => o.startsWith(String(h))) || null,
  });
}
beforeEach(reset);

function withFinding(finding) {
  db.prepare(`INSERT INTO app_vuln_scans (app_id, env, source, ecosystem, status, package_count, findings_json)
    VALUES (?, 'production', 'deploy', ?, 'findings', 4, ?)`).run(app.id, finding.ecosystem, JSON.stringify([finding]));
  openVulnRequests(db, app, 'production', 'deploy', [finding]);
  return db.prepare('SELECT id, app_slug, vuln_key FROM enhancement_requests WHERE app_slug = ? AND vuln_key LIKE ?').get(app.slug, `%"${finding.ids[0]}"]`);
}
const runRow = () => db.prepare('SELECT * FROM auto_patch_runs').get();

test('worker, Go: go.mod and go.sum are bumped in one commit, OSV is asked under Go, the co-moved module is named', async () => {
  Object.assign(repoFiles, { 'go.mod': GOMOD, 'go.sum': GOSUM, 'main.go': 'package main' });
  S.go = () => ({ goMod: GOMOD_AFTER, goSum: GOSUM_AFTER });
  const req = withFinding({ name: 'golang.org/x/net', version: 'v0.10.0', ecosystem: 'Go', ids: ['GO-2023-2102'], fixed: '0.17.0' });
  const r = await W.processRequest(db, req);
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(calls.go.map((c) => [c.module, c.version]), [['golang.org/x/net', 'v0.17.0']]);
  assert.deepEqual(calls.osv[0], [{ name: 'golang.org/x/net', version: 'v0.17.0', ecosystem: 'Go' }]);
  assert.deepEqual(calls.info[0], ['golang.org/x/net', '0.17.0', 'Go']);
  assert.deepEqual(calls.push[0].files, ['go.mod', 'go.sum']);
  assert.deepEqual(goSumParse(calls.push[0].contents[1]), ['golang.org/x/net v0.17.0', 'golang.org/x/text v0.13.0']);
  assert.match(calls.push[0].opts.message, /Also moved by the resolver: golang\.org\/x\/text v0\.9\.0 -> v0\.13\.0/);
  assert.equal(calls.admit[0], GO.GO_HELPER_MEMORY_MB);
  const row = runRow();
  assert.equal(row.from_version, 'v0.10.0');
  assert.equal(row.to_version, 'v0.17.0');
  assert.deepEqual(JSON.parse(row.lockfiles_json), ['go.sum']);
  const audit = JSON.parse(db.prepare("SELECT detail FROM audit_log WHERE action = 'change.auto_approved'").get().detail);
  assert.equal(audit.also_moved, 'golang.org/x/text v0.9.0 -> v0.13.0');
  assert.equal(calls.promote, 1);
});

test('worker, Go: a go.work at the root goes to a person before any helper runs', async () => {
  Object.assign(repoFiles, { 'go.work': 'go 1.22\nuse ./svc\n', 'svc/go.mod': GOMOD, 'svc/go.sum': GOSUM });
  const req = withFinding({ name: 'golang.org/x/net', version: 'v0.10.0', ecosystem: 'Go', ids: ['GO-2023-2102'], fixed: '0.17.0' });
  const r = await W.processRequest(db, req);
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /go\.work makes svc\/ part of a Go workspace/);
  assert.equal(calls.go.length, 0);
  assert.equal(calls.push.length, 0);
});

test('worker, crates.io: Cargo.lock only; a Cargo.toml requirement that excludes the fix goes to a person', async () => {
  Object.assign(repoFiles, { 'Cargo.toml': CARGO_TOML('1.6'), 'Cargo.lock': CARGO_LOCK('1.6.0') });
  S.cargo = () => ({ cargoLock: CARGO_LOCK('1.6.1') });
  let req = withFinding({ name: 'smallvec', version: '1.6.0', ecosystem: 'crates.io', ids: ['RUSTSEC-2021-0003'], fixed: '1.6.1' });
  let r = await W.processRequest(db, req);
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(calls.cargo.map((c) => [c.name, c.from, c.to]), [['smallvec', '1.6.0', '1.6.1']]);
  assert.deepEqual(calls.push[0].files, ['Cargo.lock']);

  reset();
  Object.assign(repoFiles, { 'Cargo.toml': CARGO_TOML('=1.6.0'), 'Cargo.lock': CARGO_LOCK('1.6.0') });
  req = withFinding({ name: 'smallvec', version: '1.6.0', ecosystem: 'crates.io', ids: ['RUSTSEC-2021-0003'], fixed: '1.6.1' });
  r = await W.processRequest(db, req);
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /requires smallvec "=1\.6\.0" in \[dependencies\], which does not allow 1\.6\.1/);
  assert.equal(calls.cargo.length, 0);
});

test('worker, PyPI: the requirements.txt pin is bumped, no helper runs', async () => {
  Object.assign(repoFiles, { 'requirements.txt': 'Django==4.2.0\nrequests==2.31.0\n' });
  const req = withFinding({ name: 'django', version: '4.2.0', ecosystem: 'PyPI', ids: ['PYSEC-2024-1'], fixed: '4.2.11' });
  const r = await W.processRequest(db, req);
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(calls.push[0].files, ['requirements.txt']);
  assert.equal(calls.push[0].contents[0], 'Django==4.2.11\nrequests==2.31.0\n');
  assert.equal(calls.admit.length, 0);
});

test('worker: an ecosystem not handled goes to a person with the list of those that are', async () => {
  const req = withFinding({ name: 'symfony/http-kernel', version: '5.4.10', ecosystem: 'Packagist', ids: ['GHSA-h7vf-5wrv-9fhv'], fixed: '5.4.20' });
  const r = await W.processRequest(db, req);
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /^Packagist \(composer\.lock\) dependencies are not auto-patched/);
});

test('worker, npm: a transitive bump that rewrote a string override commits package.json too', async () => {
  const pkg = { name: 'r', version: '1.0.0', dependencies: { glob: '^1.0.0' }, overrides: { minimatch: '5.0.12' } };
  const lock = (v) => JSON.stringify({ name: 'r', version: '1.0.0', lockfileVersion: 3, requires: true, packages: {
    '': { name: 'r', version: '1.0.0', dependencies: { glob: '^1.0.0' } },
    'node_modules/glob': { version: '1.0.0', resolved: 'https://registry.npmjs.org/glob/-/glob-1.0.0.tgz', integrity: 'sha512-g' },
    'node_modules/minimatch': { version: v, resolved: `https://registry.npmjs.org/minimatch/-/minimatch-${v}.tgz`, integrity: `sha512-${v}` },
  } }, null, 2);
  Object.assign(repoFiles, { 'package.json': JSON.stringify(pkg, null, 2), 'package-lock.json': lock('5.0.12') });
  const pkgAfter = JSON.stringify({ ...pkg, overrides: { minimatch: '5.0.13' } }, null, 2);
  S.npm = () => ({ packageJson: pkgAfter, packageLock: lock('5.0.13') });
  const req = withFinding({ name: 'minimatch', version: '5.0.12', ecosystem: 'npm', ids: ['GHSA-MM01'], fixed: '5.0.13' });
  const r = await W.processRequest(db, req);
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(calls.push[0].files, ['package-lock.json', 'package.json']);
  assert.equal(calls.push[0].contents[1], pkgAfter);
});

test('a yanked crate is called withdrawn on crates.io, not deprecated on npm', async () => {
  const { pickReplacementVersion } = await import('../server/services/autoPatch/pickVersion.js');
  const r = await pickReplacementVersion({ name: 'smallvec', fixed: '1.13.0', deprecated: 'yanked', versions: [], queryOsv: async () => ({ ok: true, findings: [] }), cooldownMs: 0, now: new Date(), ecosystem: 'crates.io' });
  assert.equal(r.ok, false);
  assert.match(r.reason, /withdrawn on crates\.io/);
  assert.doesNotMatch(r.reason, /npm/);
});
