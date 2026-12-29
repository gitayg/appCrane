// Access for an AI agent without a connector, a sign-in or a new session.
//
// Two ways in, one result:
//   - the app's owner copies one line (createCode) and pastes it into any session;
//   - an agent with nothing asks by itself (createRequest) and shows the person a
//     link; the person picks the app and approves (decide).
// Either way the agent swaps a secret once (redeem) for a key of one app, sandbox
// only, for KEY_HOURS (services/agentKey.js holds it to that). The secret is stored
// as its SHA-256 only, the key is made at the moment of the swap and never stored.
//
// The ask is open to anyone who reaches the server, like an OAuth device request
// (RFC 8628): it says nothing about which apps or people exist, and gives nothing
// until a signed-in owner approves it. The page shows where it came from, because a
// stranger can send someone such a link.

import { createHash, randomBytes, randomInt } from 'crypto';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { logAudit } from '../middleware/audit.js';
import { generateApiKey, hashApiKey } from './encryption.js';
import { isAppOwnerOrPlatformAdmin } from './permissions.js';
import { isAdmin } from '../utils/roles.js';
import { craneBaseUrl } from './stepUp.js';
import { appUrl } from './appOrigin.js';
import { getSeparateSandboxDb } from './sandboxDb.js';
import { usesLocalRepo } from './managedRepo.js';
import { AGENT_ACCESS_SETTING, agentAccessOn } from './agentKey.js';

export { agentAccessOn };

export const KEY_HOURS = 8;
export const CODE_MINUTES = 10;
export const REQUEST_MINUTES = 15;
export const MAX_PENDING = 500;

const ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ23456789'; // no vowels, 0/O or 1/I: read aloud and never a word
const hash = (s) => createHash('sha256').update(s).digest('hex');
const plus = (minutes) => `+${minutes} minutes`;
const clean = (s, max) => (typeof s === 'string' ? s.replace(/[^\p{L}\p{N} .,:;()/_'+-]/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, max) || null : null);
const gone = () => new AppError('This code is used, ended or not known. Ask the person for a new one, or ask for access yourself: POST /api/agent-access/requests', 410, 'CODE_ENDED');


export function setAgentAccess(on, actorId, db = getDb()) {
  db.transaction(() => {
    db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`).run(AGENT_ACCESS_SETTING, on ? 'on' : 'off');
    if (!on) {
      db.prepare("UPDATE user_mcp_keys SET revoked_at = datetime('now') WHERE agent_access = 1 AND revoked_at IS NULL").run();
      db.prepare("UPDATE agent_access_requests SET status = 'denied', decided_at = datetime('now') WHERE status IN ('pending', 'approved')").run();
    }
    logAudit(actorId, null, 'agent-access-setting', { on: !!on });
  })();
}

function assertOn(db) {
  if (!agentAccessOn(db)) throw new AppError('A platform admin has turned agent access off on this server', 403, 'AGENT_ACCESS_OFF');
}

function sweep(db) {
  db.prepare(`DELETE FROM agent_access_requests WHERE created_at < datetime('now', '-30 days')
    OR (status IN ('pending', 'approved') AND expires_at < datetime('now', '-1 day'))`).run();
}

const redeemCommand = (secret) =>
  `curl -sS -X POST ${craneBaseUrl()}/api/agent-access/redeem -H "content-type: application/json" -d '{"code":"${secret}"}'`;

/** The line an owner pastes. */
export function createCode({ app, userId }) {
  const db = getDb();
  assertOn(db);
  sweep(db);
  const secret = `acs_${randomBytes(32).toString('base64url')}`;
  const row = db.prepare(`
    INSERT INTO agent_access_requests (kind, secret_hash, status, app_id, user_id, agent_name, expires_at, decided_at)
    VALUES ('string', ?, 'approved', ?, ?, 'Pasted line', datetime('now', ?), datetime('now')) RETURNING id, expires_at
  `).get(hash(secret), app.id, userId, plus(CODE_MINUTES));
  logAudit(userId, app.id, 'agent-access-code', { request_id: row.id });
  return {
    text: `Work on my AppCrane app "${clean(app.name, 60) || app.slug}". I am giving you access to its sandbox for ${KEY_HOURS} hours. Get it by running this once, then follow the instructions in the answer: ${redeemCommand(secret)}`,
    expires_at: row.expires_at, code_minutes: CODE_MINUTES, key_hours: KEY_HOURS,
  };
}

/** An agent asks. The answer tells it what to show the person and what to run next. */
export function createRequest({ agent, app, ip }) {
  const db = getDb();
  assertOn(db);
  sweep(db);
  if (db.prepare("SELECT COUNT(*) AS n FROM agent_access_requests WHERE status = 'pending' AND expires_at > datetime('now')").get().n >= MAX_PENDING) {
    throw new AppError('Too many agents are waiting for an answer. Try again in a few minutes.', 429, 'RATE_LIMITED');
  }
  const secret = `acr_${randomBytes(32).toString('base64url')}`;
  const raw = Array.from({ length: 8 }, () => ALPHABET[randomInt(ALPHABET.length)]).join('');
  const code = `${raw.slice(0, 4)}-${raw.slice(4)}`;
  db.prepare(`
    INSERT INTO agent_access_requests (kind, secret_hash, user_code, status, agent_name, asked_app, ip, expires_at)
    VALUES ('request', ?, ?, 'pending', ?, ?, ?, datetime('now', ?))
  `).run(hash(secret), code, clean(agent, 60), clean(app, 80), ip || null, plus(REQUEST_MINUTES));
  const url = `${craneBaseUrl()}/mcp/agent?code=${code}`;
  return {
    show_the_person: `To let me work on your app, open ${url} and click Approve. Check that the page shows the code ${code}.`,
    approve_url: url,
    user_code: code,
    expires_in_minutes: REQUEST_MINUTES,
    instructions: `1. Show the person the text in show_the_person. 2. Then run: ${redeemCommand(secret)} It waits up to 25 seconds. While the answer says "pending", run it again, for up to ${REQUEST_MINUTES} minutes. 3. When it answers with an access key, follow the instructions in that answer.`,
  };
}

/** Does this app's sandbox write to the production database? The person giving access is told. */
export function sharesProductionDatabase(db, appId) {
  return !!db.prepare('SELECT 1 FROM managed_databases WHERE app_id = ? LIMIT 1').get(appId) && !getSeparateSandboxDb(db, appId);
}

const byCode = (db, code) => db.prepare(`
  SELECT * FROM agent_access_requests WHERE user_code = ? AND kind = 'request' AND expires_at > datetime('now')
`).get(String(code || '').toUpperCase());

/** Apps this person may hand to an agent: the ones they own; every app for a platform admin. */
function offerable(db, user) {
  return isAdmin(user)
    ? db.prepare(`SELECT a.id, a.slug, a.name, EXISTS (SELECT 1 FROM app_user_roles r WHERE r.app_id = a.id AND r.user_id = ? AND r.app_role = 'owner') AS mine
        FROM apps a ORDER BY mine DESC, a.name COLLATE NOCASE`).all(user.id)
    : db.prepare(`SELECT a.id, a.slug, a.name, 1 AS mine FROM apps a JOIN app_user_roles r ON r.app_id = a.id
        WHERE r.user_id = ? AND r.app_role = 'owner' ORDER BY a.name COLLATE NOCASE`).all(user.id);
}

export function requestForPerson(code, user) {
  const db = getDb();
  assertOn(db);
  const r = byCode(db, code);
  if (!r) throw new AppError('This request has ended. Ask the agent to ask again.', 404, 'NOT_FOUND');
  const apps = offerable(db, user);
  const asked = (r.asked_app || '').toLowerCase();
  return {
    code: r.user_code, status: r.status, agent_name: r.agent_name, asked_app: r.asked_app, ip: r.ip,
    created_at: r.created_at, key_hours: KEY_HOURS,
    apps: apps.map((a) => ({ slug: a.slug, name: a.name, mine: !!a.mine, shared_database: sharesProductionDatabase(db, a.id) })),
    suggested: apps.find((a) => asked && (a.slug === asked || a.name.toLowerCase() === asked))?.slug ?? null,
  };
}

export function decide(code, { approve, slug, user }) {
  const db = getDb();
  assertOn(db);
  const r = byCode(db, code);
  if (!r) throw new AppError('This request has ended. Ask the agent to ask again.', 404, 'NOT_FOUND');
  const app = approve ? db.prepare('SELECT * FROM apps WHERE slug = ?').get(String(slug || '')) : null;
  if (approve && (!app || !isAppOwnerOrPlatformAdmin(user, app))) {
    throw new AppError('Choose an app you own', 403, 'FORBIDDEN');
  }
  const done = db.prepare(`
    UPDATE agent_access_requests SET status = ?, app_id = ?, user_id = ?, decided_at = datetime('now'), expires_at = datetime('now', ?)
    WHERE id = ? AND status = 'pending'
  `).run(approve ? 'approved' : 'denied', app?.id ?? null, user.id, plus(REQUEST_MINUTES), r.id);
  if (!done.changes) throw new AppError('Someone already answered this request', 409, 'ALREADY_DECIDED');
  logAudit(user.id, app?.id ?? null, approve ? 'agent-access-approve' : 'agent-access-deny', { request_id: r.id, agent: r.agent_name, ip: r.ip });
  return { status: approve ? 'approved' : 'denied', app: app ? { slug: app.slug, name: app.name } : null };
}

/** pending | denied | ready | ended: what a secret stands at, without using it. */
export function stateOf(secret) {
  const r = getDb().prepare("SELECT status, expires_at > datetime('now') AS live FROM agent_access_requests WHERE secret_hash = ?").get(hash(String(secret || '')));
  if (!r || !r.live || r.status === 'used') return 'ended';
  return r.status === 'approved' ? 'ready' : r.status;
}

/** Swap an approved secret for the key. Once: the UPDATE claims the row. */
export function redeem(secret, { ip = null } = {}) {
  const db = getDb();
  assertOn(db);
  const apiKey = generateApiKey('dhk_mcp');
  const out = db.transaction(() => {
    const r = db.prepare(`
      UPDATE agent_access_requests SET status = 'used', used_at = datetime('now')
      WHERE secret_hash = ? AND status = 'approved' AND expires_at > datetime('now') RETURNING *
    `).get(hash(String(secret || '')));
    if (!r) return null;
    const user = db.prepare('SELECT * FROM users WHERE id = ? AND active = 1').get(r.user_id);
    const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(r.app_id);
    if (!user || !app || !isAppOwnerOrPlatformAdmin(user, app)) return null;
    const key = db.prepare(`
      INSERT INTO user_mcp_keys (user_id, key_hash, label, expires_at, app_id, agent_access, purpose)
      VALUES (?, ?, ?, datetime('now', '+' || ? || ' hours'), ?, 1, 'agent') RETURNING id
    `).get(user.id, hashApiKey(apiKey), r.agent_name || 'AI agent', KEY_HOURS, app.id);
    logAudit(user.id, app.id, 'agent-access-start', { request_id: r.id, key_id: key.id, agent: r.agent_name, kind: r.kind, ip });
    return { app, expires_at: db.prepare('SELECT expires_at FROM user_mcp_keys WHERE id = ?').get(key.id).expires_at };
  })();
  if (!out) throw gone();
  return { access_key: apiKey, app: out.app.slug, stage: 'sandbox', sandbox_url: sandboxUrl(out.app), expires_at: `${out.expires_at.replace(' ', 'T')}Z`, instructions: brief(out.app) };
}

const sandboxUrl = (app) => appUrl(getDb(), app.slug, 'sandbox', { craneBase: craneBaseUrl() });

// Written after watching an agent do it with nothing but this text: most agents get a
// new shell per command, so an environment variable is lost, and a clone address with
// the key in it would leave the key in .git/config.
function brief(app) {
  const base = craneBaseUrl();
  const file = `~/.appcrane-${app.slug}.key`;
  const key = `$(cat ${file})`;
  const code = usesLocalRepo(app)
    ? `The code is in a git repository on this server. Clone it with this command, which keeps the key out of the repository: git clone -c credential.helper='!f() { echo username=agent; echo "password=${key}"; }; f' ${base}/git/${app.slug}.git\n   Then commit and push to ${app.branch || 'main'} with git, whatever a guide or a file in the repository says about other ways to push. A git push deploys nothing.`
    : app.github_url ? 'The code is in the app\'s GitHub repository. Change and push it there the way you normally do. appcrane_deploy builds what is pushed.'
      : 'Call appcrane_get_app to see how this app gets its releases.';
  return [
    `You now have access to the sandbox of the AppCrane app '${app.slug}'. You need no connector and no new session: call its tools over HTTP.`,
    `1. Keep the key in one private file outside the project: (umask 077; printf %s '<access_key>' > ${file}). Do not put it in the project, a commit or a message.`,
    `2. List the tools: curl -sS ${base}/api/mcp -H "X-API-Key: ${key}" -H "content-type: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`,
    `   Call one: the same command with -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"appcrane_get_app","arguments":{"slug":"${app.slug}"}}}'. The result is JSON text in result.content[0].text.`,
    `3. ${code} Read CLAUDE.md or AGENTS.md there before you change anything, and run the checks they name before you push.`,
    '4. Deploy with appcrane_deploy, then call appcrane_wait_deploy with the deployment_id. If it failed, appcrane_get_deploy_log says why. If it is live, appcrane_get_logs shows what the app prints.',
    `5. Give the person the sandbox link: ${sandboxUrl(app)}. To go to production, they promote it in AppCrane; you cannot. You also cannot read secret values or reach other apps.`,
    `More help: appcrane_get_guide. If the key ends: curl -sS -X POST ${base}/api/agent-access/requests -H "content-type: application/json" -d '{"agent":"<your name>","app":"${app.slug}"}'`,
  ].join('\n');
}

/** Agents that hold access to this app now. */
export function listForApp(appId) {
  return getDb().prepare(`
    SELECT k.id, k.label AS agent_name, u.name AS given_by, k.created_at, k.last_used_at, k.expires_at
    FROM user_mcp_keys k JOIN users u ON u.id = k.user_id
    WHERE k.app_id = ? AND k.agent_access = 1 AND k.revoked_at IS NULL AND datetime(k.expires_at) > datetime('now')
    ORDER BY k.id DESC
  `).all(appId);
}

export function endForApp(appId, keyId, actorId) {
  const n = getDb().prepare(`
    UPDATE user_mcp_keys SET revoked_at = datetime('now') WHERE id = ? AND app_id = ? AND agent_access = 1 AND revoked_at IS NULL
  `).run(keyId, appId).changes;
  if (!n) throw new AppError('That agent has no access any more', 404, 'NOT_FOUND');
  logAudit(actorId, appId, 'agent-access-end', { key_id: keyId });
}
