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

test('recipients: the app owners, exactly as the dependency auto-patch e-mail; not members or platform admins', () => {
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
  // A different outcome of the same run is a new e-mail.
  assert.equal(sendImagePatchMail(db, app, { ...row, status: 'rolled_back', production_deployment_id: 12 }), 2);
});
