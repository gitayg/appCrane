import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Memory eviction (services/memoryEviction.js): a start that does not fit stops the
// longest-idle app envs (Idle reclaim's eligibility, idle for 24 h or more, not the env
// being started), through Idle reclaim's own stop (envWake.sleepEnv), oldest first,
// until it fits, at most 3; the platform admins hear about each. Plus the admission
// mail's committed figures: every one is the figure after this start.
// Docker is a recording PATH shim (the memory-admission.test.js pattern).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-mem-evict-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const SHIM_DIR = join(process.env.DATA_DIR, 'bin');
const ARGV_LOG = join(process.env.DATA_DIR, 'docker-argv.log');
const RULES = join(process.env.DATA_DIR, 'docker-rules.json');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n' +
  'const { appendFileSync, readFileSync, existsSync } = require("fs");\n' +
  'const argv = process.argv.slice(2);\n' +
  'appendFileSync(process.env.CRANE_TEST_DOCKER_LOG, argv.map(a => a + "\\n").join("") + "\\0");\n' +
  'const rf = process.env.CRANE_TEST_DOCKER_RULES;\n' +
  'const rules = rf && existsSync(rf) ? JSON.parse(readFileSync(rf, "utf8")) : [];\n' +
  'for (const r of rules) {\n' +
  '  if (r.match.every(tok => argv.includes(tok))) {\n' +
  '    process.stdout.write(r.stdout || "");\n' +
  '    process.exit(r.code || 0);\n' +
  '  }\n' +
  '}\n' +
  'process.stdout.write("0123456789abcdef\\n");\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_LOG = ARGV_LOG;
process.env.CRANE_TEST_DOCKER_RULES = RULES;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const MiB = 1024 * 1024;
const HOUR = 3600_000;
const DAY = 24 * HOUR;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();
db.prepare("INSERT INTO settings (key, value) VALUES ('cpu_admission_mode', 'off')").run();
const adm = await import('../server/services/memoryAdmission.js');
const snap = await import('../server/services/dockerSnapshot.js');
const ev = await import('../server/services/memoryEviction.js');
const { idleReclaimNote, sleepRow } = await import('../server/services/envSleepState.js');
const { notifyMemoryAdmission } = await import('../server/services/memoryAdmissionMail.js');

function host({ totalMb = 4096, containers = [] }) {
  const ids = containers.map((_, i) => `id${i}`);
  writeFileSync(RULES, JSON.stringify([
    { match: ['network', 'inspect'], stdout: 'false|172.20.0.0/16\n' },
    { match: ['info', '--format', snap.INFO_FORMAT], stdout: `2\t${totalMb * MiB}\t/var/lib/docker\n` },
    { match: ['ps', '-q'], stdout: ids.join('\n') + (ids.length ? '\n' : '') },
    { match: ['inspect', snap.SNAPSHOT_INSPECT_FORMAT], stdout: containers.map(c => [`/${c.name}`, 'running', 1, '', 0, c.mb * MiB, (c.resMb || 0) * MiB, 0, 0, 0, 0, JSON.stringify(c.labels || {}), ''].join('\t')).join('\n') + '\n' },
    { match: ['stats', '--no-stream'], stdout: '\n' },
  ]));
}
function calls() {
  if (!existsSync(ARGV_LOG)) return [];
  return readFileSync(ARGV_LOG, 'utf8').split('\0').filter(r => r.trim()).map(r => r.split('\n').filter(Boolean));
}
const stops = () => calls().filter(c => c[0] === 'stop').map(c => c.at(-1));
function setSetting(key, value) {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
}
const sqlTime = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');

let slot = 700;
let seq = 0;
/** An app env with a running container of `resMb` guaranteed, last visited `visitAgoMs` ago (null: no activity row at all). */
function appEnv(prefix, env, { resMb = 512, visitAgoMs = 10 * DAY, headless = false } = {}) {
  const slug = `${prefix}${++seq}`;
  const id = db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref, resource_limits, auth_mode) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(slug, slug, slot++, 'image', 'nginx:1', JSON.stringify({ max_ram_mb: resMb * 2, max_cpu_percent: 50 }), headless ? 'headless' : 'authenticated').lastInsertRowid;
  if (visitAgoMs != null) {
    db.prepare('INSERT INTO env_activity_last (app_id, env, last_request_at, tracking_since) VALUES (?, ?, ?, ?)')
      .run(id, env, sqlTime(Date.now() - visitAgoMs), sqlTime(Date.now() - 30 * DAY));
  }
  return { slug, env, id, container: { name: `appcrane-${slug}-${env}`, labels: { slug, env }, mb: resMb * 2, resMb } };
}

let n = 0;
function makeAdmin() {
  n++;
  return db.prepare("INSERT INTO users (name, email, role, api_key_hash) VALUES (?, ?, 'platform_admin', ?) RETURNING *")
    .get(`Admin ${n}`, `admin${n}@example.test`, `hash-${n}-${Math.random()}`);
}
const ADMIN = makeAdmin();
const adminMails = () => db.prepare("SELECT subject, body_text, body_html FROM email_queue WHERE source = 'memory-admission' AND to_email = ? ORDER BY id").all(ADMIN.email);

beforeEach(() => {
  adm._resetMemoryAdmissionForTests();
  if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG);
  db.prepare("DELETE FROM email_queue WHERE source = 'memory-admission'").run();
  setSetting(adm.MODE_KEY, 'refuse');
  setSetting(adm.RESERVE_KEY, '0');
});

test('candidates: oldest idle first; blocked, unknown, visited within 24 h, already stopped and the env being started are skipped', async () => {
  const old = appEnv('old', 'production', { visitAgoMs: 10 * DAY });
  const older = appEnv('older', 'sandbox', { visitAgoMs: 20 * DAY });
  const recent = appEnv('recent', 'production', { visitAgoMs: 23 * HOUR });
  const blocked = appEnv('blocked', 'production', { visitAgoMs: 40 * DAY, headless: true });
  const unknown = appEnv('unknown', 'production', { visitAgoMs: null });
  const asleep = appEnv('asleep', 'sandbox', { visitAgoMs: 50 * DAY });
  db.prepare("INSERT INTO env_sleep (app_id, env, state, reason) VALUES (?, 'sandbox', 'waking', 'inactive')").run(asleep.id);
  const self = appEnv('self', 'production', { visitAgoMs: 60 * DAY });
  host({ containers: [old, older, recent, blocked, unknown, asleep, self].map(x => x.container) });
  const m = await adm.measureMemory({ fresh: true });
  const c = ev.evictionCandidates(db, m, { name: self.container.name, slug: self.slug, env: 'production' });
  assert.deepEqual(c.map(x => x.name), [older.container.name, old.container.name]);
});

test('a start that does not fit stops the oldest idle env, stops as soon as it fits, and mails the admins with the outcome', async () => {
  const a = appEnv('fa', 'production', { visitAgoMs: 9 * DAY });   // second oldest
  const b = appEnv('fb', 'sandbox', { visitAgoMs: 15 * DAY });     // oldest
  const big = { name: 'appcrane-db-postgres', labels: { 'appcrane-db': 'postgres' }, mb: 6144, resMb: 2560 };
  // 4096 capacity: 512 + 512 + 2560 = 3584 committed. A 1536 MB app (768 guaranteed) is 4352: 256 over.
  host({ containers: [a.container, b.container, big] });
  const r = await adm.admitContainer({ name: 'appcrane-newapp-production', memoryMb: 1536, kind: 'app', slug: 'newapp', env: 'production' });
  assert.equal(r.allowed, true);
  assert.deepEqual(r.evicted.map(e => e.name), [b.container.name], 'only the oldest, then it fits');
  assert.equal(r.verdict.fits, true);
  assert.deepEqual(stops(), [b.container.name], 'docker stop of that container only');

  const row = sleepRow(db, b.id, 'sandbox');
  assert.equal(row.state, 'sleeping');
  assert.equal(row.reason, 'memory');
  const day = (ms) => new Date(ms).toISOString().slice(0, 10);
  assert.equal(idleReclaimNote(row),
    `Stopped on ${day(Date.now())} to free memory for newapp (production); no visitors since ${day(Date.now() - 15 * DAY)}. It starts again on the next visit.`);

  const audit = db.prepare("SELECT detail FROM audit_log WHERE action = 'memory.eviction' AND app_id = ?").get(b.id);
  assert.ok(audit, 'eviction audited');
  assert.equal(JSON.parse(audit.detail).freed_mb, 512);

  const mails = adminMails();
  assert.equal(mails.length, 1, 'a fitting start after an eviction mails the platform admins');
  assert.match(mails[0].subject, /stopped 1 idle environment to start newapp \(production\)/);
  assert.match(mails[0].body_text, new RegExp(`${b.slug} \\(sandbox\\): last visit ${day(Date.now() - 15 * DAY)} \\d\\d:\\d\\d UTC, 512 MB freed`));
  assert.match(mails[0].body_text, /Outcome: fits now/);
  assert.match(mails[0].body_html, /Outcome: fits now/);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM email_queue WHERE source = 'memory-admission' AND to_email != ?").get(ADMIN.email).n, 0, 'no owner mail');
});

test('at most 3 envs per start; still over: refused, and the mail lists each and says still over', async () => {
  const envs = [1, 2, 3, 4].map((i) => appEnv('mx', 'production', { resMb: 256, visitAgoMs: (10 + i) * DAY }));
  const big = { name: 'appcrane-db-mariadb', labels: { 'appcrane-db': 'mariadb' }, mb: 8192, resMb: 3500 };
  // 4 x 256 + 3500 = 4524 committed; a 2048 MB app (1024) needs room 3 stops cannot make.
  host({ containers: [...envs.map(e => e.container), big] });
  await assert.rejects(
    adm.admitContainer({ name: 'appcrane-huge-sandbox', memoryMb: 2048, kind: 'app', slug: 'huge', env: 'sandbox' }),
    (e) => { assert.equal(e.code, 'INSUFFICIENT_MEMORY'); assert.match(e.message, /committed after this deploy would be 4780\/4096 MB/); return true; },
  );
  assert.deepEqual(stops(), [envs[3], envs[2], envs[1]].map(e => e.container.name), 'oldest three, the fourth left running');
  const mail = adminMails().find(m => /refused/.test(m.subject));
  assert.ok(mail, 'refusal mail to the admins');
  for (const e of [envs[3], envs[2], envs[1]]) assert.match(mail.body_text, new RegExp(`${e.slug} \\(production\\): last visit .*, 256 MB freed`));
  assert.doesNotMatch(mail.body_text, new RegExp(`${envs[0].slug} \\(production\\): last visit`));
  assert.match(mail.body_text, /Outcome: still over capacity after stopping 3 environments/);
});

test('nothing eligible: falls through to today\'s refusal with no stop; off mode measures nothing and stops nothing', async () => {
  const fresh = appEnv('fresh', 'production', { visitAgoMs: 2 * HOUR });
  host({ containers: [fresh.container, { name: 'appcrane-db-x', labels: { 'appcrane-db': 'postgres' }, mb: 8000, resMb: 3800 }] });
  await assert.rejects(adm.admitContainer({ name: 'appcrane-nf-production', memoryMb: 1024, kind: 'app', slug: 'nf', env: 'production' }), { code: 'INSUFFICIENT_MEMORY' });
  assert.deepEqual(stops(), []);
  setSetting(adm.MODE_KEY, 'off');
  if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG);
  const r = await adm.admitContainer({ name: 'appcrane-nf-production', memoryMb: 99999, kind: 'app', slug: 'nf', env: 'production' });
  assert.equal(r.skipped, true);
  assert.deepEqual(calls(), []);
});

test('warn mode evicts too, and the warning mail lists what was stopped', async () => {
  setSetting(adm.MODE_KEY, 'warn');
  const a = appEnv('wv', 'sandbox', { resMb: 128, visitAgoMs: 3 * DAY });
  host({ containers: [a.container, { name: 'appcrane-db-w', labels: { 'appcrane-db': 'postgres' }, mb: 8000, resMb: 3900 }] });
  const r = await adm.admitContainer({ name: 'appcrane-wnew-production', memoryMb: 1024, kind: 'app', slug: 'wnew', env: 'production', onWarn: 'silent' });
  assert.equal(r.warned, true);
  assert.deepEqual(r.evicted.map(e => e.slug), [a.slug]);
  const mail = adminMails()[0];
  assert.ok(mail, 'mailed although onWarn is silent, because an env was stopped');
  assert.match(mail.body_text, /Outcome: still over capacity after stopping 1 environment/);
});

// ---------------------------------------------------------------- one committed figure in the mail

test('every committed figure in the admission mail and its audit row is the one after this start', async () => {
  // Reproduces the mismatch seen in production: the headline said "after" while the list said "before".
  host({ totalMb: 14131, containers: [{ name: 'appcrane-db-big', labels: { 'appcrane-db': 'postgres' }, mb: 40000, resMb: 17152 }] });
  const m = await adm.measureMemory({ fresh: true });
  const verdict = { ...adm.decide({ measurement: m, name: 'appcrane-x-sandbox', newBytes: 256 * MiB }), maxBytes: 512 * MiB, guaranteed: true };
  const message = adm.warningMessage({ subject: 'x (sandbox)', what: 'deploy', verdict });
  await notifyMemoryAdmission({ db, outcome: 'warned', message, verdict, measurement: m, subject: 'x (sandbox)', what: 'deploy', slug: 'x', env: 'sandbox' });
  const mail = adminMails().at(-1);
  const cap = 14131;
  const figures = new Set();
  for (const mm of mail.body_text.matchAll(new RegExp(`(\\d+)(?:/| MB of )${cap} MB`, 'g'))) figures.add(Number(mm[1]));
  assert.deepEqual([...figures], [17408], `one committed figure, the one after the start: ${mail.body_text}`);
  const audit = JSON.parse(db.prepare("SELECT detail FROM audit_log WHERE action = 'memory.admission.warned' ORDER BY id DESC LIMIT 1").get().detail);
  assert.equal(audit.committed_mb, 17408);
  assert.match(mail.body_text, /Committed before this deploy: 17152 MB/, 'the before figure only when labelled');
});
