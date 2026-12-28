import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// What each app costs (services/appCosts.js).
const ROOT = mkdtempSync(join(tmpdir(), 'crane-costs-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'silent';
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const C = await import('../server/services/appCosts.js');
const { recordUsage } = await import('../server/services/llmGateway/usage.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');

const user = (name, role = 'user', department = null) => {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name,email,role,api_key_hash,active,department) VALUES (?,?,?,?,1,?)').run(name, `${name}@t.test`, role, hashApiKey(key), department).lastInsertRowid);
  return { id, key, row: (x = {}) => ({ ...db.prepare('SELECT * FROM users WHERE id = ?').get(id), ...x }) };
};
const ana = user('ana', 'user', 'Finance'), ben = user('ben'), member = user('member'), root = user('root', 'platform_admin');
let slot = 800;
function mkApp(slug, owner, created = '2026-01-01 00:00:00') {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,created_at) VALUES (?,?,?,'managed',?)").run(slug, slug, slot++, created).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, owner.id);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'user')").run(id, member.id);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/appCosts.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const srv = api.listen(0);
after(() => { srv.close(); rmSync(ROOT, { recursive: true, force: true }); });
const call = async (who, method, path, body) => {
  const r = await fetch(`http://127.0.0.1:${srv.address().port}/api${path}`, { method, headers: { 'X-API-Key': who.key, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  return { status: r.status, text, json: r.headers.get('content-type')?.includes('json') ? JSON.parse(text) : null };
};
beforeEach(() => {
  for (const t of ['app_cost_days', 'app_teams', 'llm_gateway_usage', 'coder_sessions', 'enhancement_jobs', 'enhancement_requests', 'app_user_roles', 'apps']) db.prepare(`DELETE FROM ${t}`).run();
  C.setServerPrice(db, null);
});
const NOV = Date.parse('2026-11-10T12:00:00Z'), DEC = Date.parse('2026-12-16T12:00:00Z');
const GB = 1024 ** 3;

test('the server price is split half by memory over time, half by disk, and adds up', () => {
  const a = mkApp('aa', ana), b = mkApp('bb', ben), idle = mkApp('idle', ben);
  for (let i = 0; i < 12; i++) { C.noteMemory(db, a.id, 'production', 3072, 50, 1 / 12, NOV); C.noteMemory(db, b.id, 'production', 1024, 0, 1 / 12, NOV); }
  C.noteDisk(db, a.id, 'production', 9 * GB, NOV); C.noteDisk(db, a.id, 'production', 1 * GB, NOV); C.noteDisk(db, a.id, 'production', null, NOV);
  C.noteDisk(db, b.id, 'production', 2 * GB, NOV); C.noteDisk(db, b.id, 'sandbox', 1 * GB, NOV);
  let c = C.monthCosts(db, '2026-11', DEC);
  const row = (s) => c.apps.find((x) => x.slug === s);
  assert.equal(row('aa').hosting_usd, null, 'no price, no money');
  assert.equal(c.totals.hosting_usd, null);
  assert.equal(row('aa').mem_gb_hours, 3); assert.equal(row('aa').cpu_hours, 0.5);
  assert.equal(row('aa').disk_bytes, 1 * GB, 'the last reading of a day'); assert.equal(row('bb').disk_bytes, 3 * GB, 'both environments');
  C.setServerPrice(db, 100);
  c = C.monthCosts(db, '2026-11', DEC);
  assert.equal(row('aa').hosting_usd, 50); assert.equal(row('bb').hosting_usd, 50); assert.equal(row('idle').hosting_usd, 0);
  assert.equal(c.totals.hosting_usd, 100);
  // The running month pays for the days that have passed: 15.5 of 31.
  C.noteMemory(db, a.id, 'production', 1024, 0, 1, DEC);
  c = C.monthCosts(db, null, DEC);
  assert.equal(c.month, '2026-12'); assert.equal(c.running, true);
  assert.equal(row('aa').hosting_usd, 50, 'all by memory while there is no disk reading');
  assert.equal(row('aa').mem_avg_mb, Math.round(1024 / (15.5 * 24)));
  assert.throws(() => C.monthCosts(db, '2027-01', DEC)); assert.throws(() => C.monthCosts(db, '2026-13', DEC));
});

test('AI: the gateway by day, coder sessions and request jobs by month, never an older app with the same address', () => {
  const a = mkApp('ai', ana, '2026-11-05 00:00:00');
  const use = { appId: a.id, env: 'production', provider: 'x', endpoint: 'e', model: 'm' };
  recordUsage({ ...use, outcome: 'ok', costUsd: 1.25 }); recordUsage({ ...use, outcome: 'ok', costUsd: 0.5 });
  recordUsage({ ...use, outcome: 'ok', costUsd: null }); recordUsage({ ...use, outcome: 'refused' }); recordUsage({ ...use, outcome: 'error' });
  const session = (id, cents, at) => db.prepare("INSERT INTO coder_sessions (id, app_slug, user_id, branch_name, cost_usd_cents, created_at) VALUES (?, 'ai', ?, 'b', ?, ?)").run(id, ana.id, cents, at);
  session('old', 9900, '2026-11-01 00:00:00'); session('nov', 300, '2026-11-20 00:00:00'); session('dec', 700, '2026-12-01 00:00:00');
  const req = Number(db.prepare("INSERT INTO enhancement_requests (app_slug, message) VALUES ('ai', 'x')").run().lastInsertRowid);
  db.prepare("INSERT INTO enhancement_jobs (enhancement_id, phase, cost_usd_cents, created_at) VALUES (?, 'plan', 45, '2026-11-21 00:00:00')").run(req);
  const nov = C.monthCosts(db, '2026-11', DEC).apps[0];
  assert.equal(nov.ai_build_usd, 3.45); assert.equal(nov.total_usd, 3.45);
  const now = C.monthCosts(db).apps[0];
  assert.equal(now.ai_app_usd, 1.75); assert.equal(now.ai_unpriced, 1);
});

test('a team is what an admin set, else the owner department; teams add up', () => {
  const a = mkApp('t1', ana), b = mkApp('t2', ben), c = mkApp('t3', ben);
  for (const x of [a, b, c]) C.noteAi(db, x.id, 'production', 10, true, NOV);
  C.setTeam(db, b, ' Finance ');
  const m = C.monthCosts(db, '2026-11', DEC);
  assert.deepEqual(m.teams.map((t) => [t.team, t.apps, t.total_usd]), [['Finance', 2, 20], [null, 1, 10]]);
  C.setTeam(db, b, null);
  assert.equal(C.monthCosts(db, '2026-11', DEC).apps.find((x) => x.slug === 't2').team, null);
  assert.throws(() => C.setTeam(db, b, 'x'.repeat(61)));
});

test('every app is for platform admins, one app for its owner; the CSV runs no formula', async () => {
  const a = mkApp('mine', ana); mkApp('theirs', ben);
  db.prepare("UPDATE apps SET name = '=1+1' WHERE id = ?").run(a.id);
  for (const who of [ana, member]) for (const [m, p, b] of [['GET', '/admin/costs'], ['GET', '/admin/costs.csv'], ['PUT', '/admin/costs/settings', { server_monthly_usd: 5 }], ['PUT', '/admin/costs/teams/mine', { team: 'x' }], ['GET', '/apps/theirs/costs']]) assert.equal((await call(who, m, p, b)).status, 403, `${m} ${p}`);
  assert.equal((await call(member, 'GET', '/apps/mine/costs')).status, 403);
  assert.equal((await call(ana, 'GET', '/apps/mine/costs')).json.months[0].slug, 'mine');
  assert.equal((await call(root, 'GET', '/admin/costs')).json.apps.length, 2);
  assert.match((await call(root, 'GET', '/admin/costs.csv')).text, /,mine,'=1\+1,Finance,ana,/);
  for (const v of [0, -1, '5', 1e9, undefined]) assert.equal((await call(root, 'PUT', '/admin/costs/settings', { server_monthly_usd: v })).status, 400, String(v));
  assert.equal((await call(root, 'PUT', '/admin/costs/settings', { server_monthly_usd: 40.5 })).json.server_monthly_usd, 40.5);
  assert.equal((await call(root, 'PUT', '/admin/costs/teams/mine', { team: 'Ops' })).status, 200);
  assert.equal((await call(root, 'PUT', '/admin/costs/teams/none', { team: 'Ops' })).status, 404);
  assert.equal((await callTool(ana.row(), 'appcrane_get_costs', { slug: 'mine' })).app ?? 'mine', 'mine');
  await assert.rejects(callTool(ana.row(), 'appcrane_get_costs', {}), /platform admin/);
  await assert.rejects(callTool(root.row({ mcp_app_scope: '["mine"]' }), 'appcrane_get_costs', {}), /platform admin/, 'a key held to one app lists no others');
  await callTool(root.row(), 'appcrane_get_costs', {});
});

test('the migration keeps what is still on record, and old months are pruned', () => {
  const a = mkApp('mig', ana);
  for (let i = 0; i < 12; i++) db.prepare("INSERT INTO metrics_history (app_id, env, cpu_percent, mem_mb, recorded_at) VALUES (?, 'production', 100, 512, '2026-11-10 10:00:00')").run(a.id);
  db.prepare("INSERT INTO llm_gateway_usage (app_id, env, provider, endpoint, outcome, cost_usd, created_at) VALUES (?, 'production', 'x', 'e', 'ok', 2, '2026-11-10 10:00:00')").run(a.id);
  db.prepare("INSERT INTO llm_gateway_usage (app_id, env, provider, endpoint, outcome, cost_usd, created_at) VALUES (?, 'production', 'x', 'e', 'ok', NULL, '2026-11-10 10:00:00')").run(a.id);
  const sql = readFileSync(new URL('../server/migrations/372-app-costs.sql', import.meta.url), 'utf8');
  db.exec(sql);
  assert.deepEqual({ ...db.prepare('SELECT mem_mb_hours, cpu_hours, ai_usd, ai_unpriced FROM app_cost_days').get() }, { mem_mb_hours: 512, cpu_hours: 1, ai_usd: 2, ai_unpriced: 1 });
  C.noteAi(db, a.id, 'production', 1, true, Date.parse('2025-11-30T00:00:00Z')); C.noteAi(db, a.id, 'production', 1, true, Date.parse('2025-12-01T00:00:00Z'));
  C.pruneCostDays(db, DEC);
  assert.equal(db.prepare('SELECT MIN(day) AS d FROM app_cost_days').get().d, '2025-12-01');
  assert.equal(C.costMonths(db, DEC).length, 13);
});
