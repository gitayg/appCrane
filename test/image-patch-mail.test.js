import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync } from 'child_process';

// Image auto-patch owner e-mail (services/autoPatch/imageMail.js): the text per
// outcome, one e-mail per run and outcome even across a restart, and the same
// recipients as the dependency auto-patch e-mail (mail.js).

const ROOT = mkdtempSync(join(tmpdir(), 'crane-image-mail-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.BASE_URL = 'http://crane.test';
delete process.env.CRANE_DOMAIN;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { imagePatchMail, sendImagePatchMail } = await import('../server/services/autoPatch/imageMail.js');
const { sendAutoPatchMail } = await import('../server/services/autoPatch/mail.js');
const W = await import('../server/services/autoPatch/imageWorker.js');
const { patchMailRecipients } = await import('../server/services/autoPatch/mailRecipients.js');

const user = (name, role = 'user', kind = 'human') => Number(db.prepare('INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES (?,?,?,1,?,?)')
  .run(name, `${name}@acme.test`, role, `h-${name}`, kind).lastInsertRowid);
const owner1 = user('olga');
const owner2 = user('omar');
const member = user('mia');
user('pat', 'platform_admin');
const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch,image_ref) VALUES ('BookStack','bookstack',971,'image','main','linuxserver/bookstack:26.05.4')").run().lastInsertRowid);
const role = db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)');
role.run(appId, owner1, 'owner');
role.run(appId, owner2, 'owner');
role.run(appId, member, 'user');
const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);

const RUN = {
  app_id: appId, env: 'production', from_ref: 'linuxserver/bookstack:26.05.4', to_ref: 'linuxserver/bookstack:26.09.3', method: 'tag',
  advisory_kind: 'high-severity', advisories_json: JSON.stringify(['CVE-2026-0001', 'CVE-2026-0002']),
  fixed_json: JSON.stringify(['CVE-2026-0001']), remaining_json: JSON.stringify(['CVE-2026-0002']),
  sandbox_deployment_id: 11, production_deployment_id: null, release_check_id: null, request_id: 5, reason: '1 of 2 advisories are gone',
};
const run = (over = {}) => ({ id: 1, ...RUN, ...over });
const mails = () => db.prepare("SELECT to_email, subject, body_text FROM email_queue WHERE source = 'image-patch' ORDER BY id").all();
function insertRun(over = {}) {
  const r = { ...RUN, from_image: `linuxserver/bookstack@sha256:${'01'.repeat(32)}`, advisory_key: Math.random().toString(36).slice(2), status: 'running', ...over };
  const cols = Object.keys(r);
  const id = Number(db.prepare(`INSERT INTO image_patch_runs (${cols.join(',')}) VALUES (${cols.map(() => '?').join(',')})`).run(...cols.map((c) => r[c])).lastInsertRowid);
  return db.prepare('SELECT * FROM image_patch_runs WHERE id = ?').get(id);
}

beforeEach(() => {
  for (const t of ['email_queue', 'image_patch_runs', 'enhancement_comments', 'enhancement_requests', 'audit_log']) db.prepare(`DELETE FROM ${t}`).run();
});

test('applied tag move: subject names from → to, body names envs, method, advisories gone and still reported, and the reason', () => {
  const m = imagePatchMail(app, run({ status: 'applied', production_deployment_id: 12 }));
  assert.equal(m.subject, '[AppCrane] bookstack: Moved linuxserver/bookstack:26.05.4 → linuxserver/bookstack:26.09.3 in production');
  assert.match(m.text, /- Environments: sandbox, then production/);
  assert.match(m.text, /- Image: linuxserver\/bookstack:26\.05\.4 → linuxserver\/bookstack:26\.09\.3/);
  assert.match(m.text, /- Method: newer tag of the same image/);
  assert.match(m.text, /- Advisories \(2\): CVE-2026-0001, CVE-2026-0002/);
  assert.match(m.text, /- Gone after the fix \(1\): CVE-2026-0001/);
  assert.match(m.text, /- Still reported \(1\): CVE-2026-0002/);
  assert.match(m.text, /- Note: 1 of 2 advisories are gone/);
  assert.match(m.text, /shipped it to production without a person approving it/);
});

test('applied package layer: says OS packages, and the to-ref names the packages', () => {
  const m = imagePatchMail(app, run({ status: 'applied', method: 'packages', to_ref: 'linuxserver/bookstack:26.05.4 with curl 8.9, php83 8.3.9', production_deployment_id: 12 }));
  assert.match(m.subject, /Upgraded the OS packages of linuxserver\/bookstack:26\.05\.4 in production/);
  assert.match(m.text, /- Image: linuxserver\/bookstack:26\.05\.4 → linuxserver\/bookstack:26\.05\.4 with curl 8\.9, php83 8\.3\.9/);
  assert.match(m.text, /- Method: OS-package layer on the same image/);
  assert.match(m.text, /upgraded its OS packages in a layer on the same image/);
});

test('applied_sandbox: sandbox only, nothing released to production', () => {
  const m = imagePatchMail(app, run({ status: 'applied_sandbox', env: 'sandbox' }));
  assert.match(m.subject, /in sandbox only; the app has no live production release/);
  assert.match(m.text, /- Environment: sandbox\n/);
  assert.match(m.text, /nothing was released to production/);
});

test('awaiting_approval: waits for an owner and a platform admin; nothing failed', () => {
  const m = imagePatchMail(app, run({ status: 'awaiting_approval', reason: 'promotion request #31 is waiting' }));
  assert.match(m.subject, /is in sandbox, awaiting approval for production/);
  assert.match(m.text, /app owner and a platform admin to approve/);
  assert.match(m.text, /- Status: promotion request #31 is waiting/);
});

test('rolled_back: production rolled back, a person must pick a newer image', () => {
  const m = imagePatchMail(app, run({ status: 'rolled_back', production_deployment_id: 12, reason: 'production deployment #12 failed its health check' }));
  assert.match(m.subject, /rolled back: production failed its health check/);
  assert.match(m.text, /a person must pick a newer image or upgrade it by hand/);
  assert.match(m.text, /- Why: production deployment #12 failed its health check/);
});

test('fallback: back to a person; with production touched and not rolled back, act now', () => {
  const a = imagePatchMail(app, run({ status: 'fallback', reason: 'release check #55 did not pass' }));
  assert.match(a.subject, /Image auto-patch did not fix linuxserver\/bookstack:26\.05\.4: back to you/);
  assert.match(a.text, /a person must read the reason below and move the image or upgrade it by hand/);
  assert.match(a.text, /- Why: release check #55 did not pass/);
  const b = imagePatchMail(app, run({ status: 'fallback', production_deployment_id: 12 }));
  assert.match(b.subject, /failed in production and was NOT rolled back: act now/);
  assert.match(b.text, /A person must check production and roll it back now/);
});

test('deferred, running and ineligible send nothing', () => {
  for (const status of ['deferred', 'running', 'ineligible']) assert.equal(sendImagePatchMail(db, app, run({ status })), 0);
  assert.equal(mails().length, 0);
});

test('recipients of a success: the app owners, exactly as the dependency auto-patch e-mail; not members or platform admins', () => {
  assert.equal(sendImagePatchMail(db, app, run({ id: 1, status: 'applied', production_deployment_id: 12 })), 2);
  const image = mails().map((m) => m.to_email).sort();
  assert.deepEqual(image, ['olga@acme.test', 'omar@acme.test']);
  sendAutoPatchMail(db, app, { id: 1, status: 'applied', package: 'lodash', from_version: '1', to_version: '2', advisory_id: 'GHSA-1', ecosystem: 'npm', release_check_id: null });
  const npm = db.prepare("SELECT to_email FROM email_queue WHERE source = 'auto-patch' ORDER BY to_email").all().map((r) => r.to_email);
  assert.deepEqual(npm, image);
});

test('the worker e-mails when a run ends (an interrupted run becomes a fallback), once per run and outcome, also in a new process', () => {
  const r = insertRun();
  assert.equal(W.recoverInterruptedRuns(db), 1);
  const sent = mails();
  assert.equal(sent.length, 2, 'one e-mail to each owner');
  assert.match(sent[0].subject, /back to you/);
  assert.match(sent[0].body_text, /AppCrane restarted while this move was running/);
  assert.equal(W.recoverInterruptedRuns(db), 0, 'a finished run is not finished again');
  const row = db.prepare('SELECT * FROM image_patch_runs WHERE id = ?').get(r.id);
  assert.equal(sendImagePatchMail(db, app, row), 0, 'the same run and outcome is deduped');
  // A restart: a separate Node process on the same DATA_DIR sends the same run again.
  const script = `const { initDb, getDb } = await import(${JSON.stringify(new URL('../server/db.js', import.meta.url).href)});
    initDb(); const db = getDb();
    const { sendImagePatchMail } = await import(${JSON.stringify(new URL('../server/services/autoPatch/imageMail.js', import.meta.url).href)});
    const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(${appId});
    const run = db.prepare('SELECT * FROM image_patch_runs WHERE id = ?').get(${r.id});
    process.stdout.write(String(sendImagePatchMail(db, app, run)));`;
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', script], { env: process.env, stdio: ['ignore', 'pipe', 'inherit'] }).toString();
  assert.equal(out.trim().split('\n').pop(), '0');
  assert.equal(mails().length, 2);
  // A different outcome of the same run is a new e-mail; a rollback in production also reaches the platform admin.
  assert.equal(sendImagePatchMail(db, app, { ...row, status: 'rolled_back', production_deployment_id: 12 }), 3);
});

// A run that failed in production (rolled back, or not rolled back) also reaches
// every active platform admin with an e-mail, once per address; every other
// outcome stays with the owners. Same rule for both mailers.
const NPM = { status: 'applied', package: 'lodash', from_version: '1', to_version: '2', advisory_id: 'GHSA-1', ecosystem: 'npm', release_check_id: null, request_id: 5 };
const MAILERS = [
  ['image', (r) => sendImagePatchMail(db, app, run(r)), 'image-patch'],
  ['dependency', (r) => sendAutoPatchMail(db, app, { id: 1, ...NPM, ...r }), 'auto-patch'],
];
const queued = (source) => db.prepare('SELECT to_email, body_html, idempotency_key FROM email_queue WHERE source = ? ORDER BY to_email').all(source);
const OWNER_LINE = 'You receive this as an owner of the app.';
const ADMIN_LINE = 'You receive this as a platform admin because an auto-patch failed in production.';

for (const [kind, send, source] of MAILERS) {
  test(`${kind}: rolled_back and not-rolled-back production failures mail the platform admin too, with the admin footer`, () => {
    for (const [i, over] of [{ status: 'rolled_back', production_deployment_id: 12 }, { status: 'fallback', production_deployment_id: 12 }].entries()) {
      db.prepare('DELETE FROM email_queue').run();
      assert.equal(send({ id: 40 + i, ...over }), 3, over.status);
      const q = queued(source);
      assert.deepEqual(q.map((m) => m.to_email), ['olga@acme.test', 'omar@acme.test', 'pat@acme.test']);
      const pat = q.find((m) => m.to_email === 'pat@acme.test');
      assert.ok(pat.body_html.includes(ADMIN_LINE) && !pat.body_html.includes(OWNER_LINE), 'admin footer');
      assert.match(pat.idempotency_key, new RegExp(`^${source}:${40 + i}:${over.status}:admin:\\d+$`));
      const olga = q.find((m) => m.to_email === 'olga@acme.test');
      assert.ok(olga.body_html.includes(OWNER_LINE) && !olga.body_html.includes(ADMIN_LINE), 'owner footer');
      assert.equal(olga.idempotency_key, `${source}:${40 + i}:${over.status}:${owner1}`, 'owner key format unchanged');
    }
  });

  test(`${kind}: applied, sandbox only, awaiting approval and a fallback before production stay with the owners`, () => {
    for (const over of [{ status: 'applied', production_deployment_id: 12 }, { status: 'applied_sandbox', env: 'sandbox' }, { status: 'awaiting_approval' }, { status: 'fallback', production_deployment_id: null }]) {
      db.prepare('DELETE FROM email_queue').run();
      assert.equal(send({ id: 50, ...over }), 2, over.status);
      assert.deepEqual(queued(source).map((m) => m.to_email), ['olga@acme.test', 'omar@acme.test'], over.status);
    }
  });

  test(`${kind}: an owner who is also an admin gets one mail as owner; inactive admins and admins without an e-mail get none; a re-send queues nothing`, () => {
    const extra = [];
    try {
      const both = user(`bo${kind}`, 'platform_admin');
      extra.push(both);
      db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, both);
      // A second admin account on the same address, in other case: still one mail to that address.
      extra.push(Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES (?,?,'platform_admin',1,?,'human')").run(`BO2${kind}`, `BO${kind.toUpperCase()}@ACME.TEST`, `h-bo2${kind}`).lastInsertRowid));
      extra.push(Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES (?,?,'platform_admin',0,?,'human')").run(`ina${kind}`, `ina${kind}@acme.test`, `h-ina${kind}`).lastInsertRowid));
      extra.push(Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES (?,'  ','platform_admin',1,?,'human')").run(`blank${kind}`, `h-blank${kind}`).lastInsertRowid));
      extra.push(Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES (?,NULL,'platform_admin',1,?,'human')").run(`null${kind}`, `h-null${kind}`).lastInsertRowid));
      // The recipient list itself leaves them out (the queue's own recipient check is a second line, not relied on here).
      assert.deepEqual(patchMailRecipients(db, appId, { status: 'rolled_back' }).map((r) => `${r.as}:${r.email}`).sort(),
        [`owner:bo${kind}@acme.test`, 'admin:pat@acme.test', 'owner:olga@acme.test', 'owner:omar@acme.test'].sort());
      assert.equal(send({ id: 60, status: 'rolled_back', production_deployment_id: 12 }), 4);
      const q = queued(source);
      assert.deepEqual(q.map((m) => m.to_email), [`bo${kind}@acme.test`, 'olga@acme.test', 'omar@acme.test', 'pat@acme.test']);
      const bo = q.find((m) => m.to_email === `bo${kind}@acme.test`);
      assert.equal(bo.idempotency_key, `${source}:60:rolled_back:${both}`, 'reached as an owner');
      assert.ok(bo.body_html.includes(OWNER_LINE));
      assert.equal(send({ id: 60, status: 'rolled_back', production_deployment_id: 12 }), 0, 're-send is deduped');
      assert.equal(queued(source).length, 4);
    } finally {
      for (const id of extra) {
        db.prepare('DELETE FROM app_user_roles WHERE user_id = ?').run(id);
        db.prepare('DELETE FROM users WHERE id = ?').run(id);
      }
    }
  });
}

test('the image worker: a run interrupted after production was promoted ends as a not-rolled-back fallback and mails the platform admin too', () => {
  insertRun({ production_deployment_id: 12 });
  assert.equal(W.recoverInterruptedRuns(db), 1);
  const sent = mails();
  assert.deepEqual(sent.map((m) => m.to_email).sort(), ['olga@acme.test', 'omar@acme.test', 'pat@acme.test']);
  assert.match(sent[0].subject, /failed in production and was NOT rolled back: act now/);
});
