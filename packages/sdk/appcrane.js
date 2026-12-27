// AppCrane for Node apps: who is using the app, e-mail, chat messages, audit events,
// tasks and platform connections. One file, no dependencies, Node 18 or newer.
//
//   import { currentUser, sendEmail } from './appcrane.js'
//
// Server code only: the token it uses must never reach a browser. The Python version
// is appcrane.py, and `crane dev` (crane-dev.mjs) answers all of it on your computer.

import { createHmac, timingSafeEqual } from 'node:crypto';

export const VERSION = '1.0.0';

const SIGNED = [
  'x-appcrane-user', 'x-appcrane-user-id', 'x-appcrane-user-email', 'x-appcrane-user-name', 'x-appcrane-user-role',
  'x-appcrane-app-role', 'x-appcrane-is-admin', 'x-appcrane-app-roles', 'x-appcrane-auth-via',
];
const SIGNED_V3 = [...SIGNED, 'x-appcrane-auth-time', 'x-appcrane-auth-mfa'];
const MAX_AGE_SEC = 300;
const RANK = { none: 0, viewer: 1, user: 2, admin: 3, owner: 4 };

/** What AppCrane or this file refused. `status` is an HTTP status, `code` a short word. */
export class AppCraneError extends Error {
  constructor(message, status, code) { super(message); this.name = 'AppCraneError'; this.status = status; this.code = code; }
}

// Works with a Node/Express request, a Fetch Request (Next.js, Hono) and a plain object.
function reader(req) {
  const h = req?.headers ?? req ?? {};
  if (typeof h.get === 'function') return (n) => h.get(n) || '';
  const low = {};
  for (const [k, v] of Object.entries(h)) low[k.toLowerCase()] = Array.isArray(v) ? v.join(',') : String(v ?? '');
  return (n) => low[n] || '';
}

const sign = (secret, version, ts, names, get) => createHmac('sha256', secret)
  .update([`appcrane-identity-${version}`, ts, ...names.map((n) => `${n}:${get(n)}`)].join('\n')).digest('base64url');

/**
 * The person behind this request, or null when AppCrane sent none (a health check, or a
 * path without sign-in). Throws an AppCraneError with status 401 when the headers are
 * there but AppCrane did not sign them, or signed them more than five minutes ago.
 *
 * { id, email, name, role, isAdmin, roles, via, viewedBy, authTime, mfa }
 *   role      owner | admin | user | viewer: compare it with atLeast()
 *   roles     the roles your app defines for itself
 *   via       'session', 'app-key' (a script), or 'view-as' (an owner trying the sandbox as this person)
 *   viewedBy  the id of that owner, else null
 */
export function currentUser(req, { secret = process.env.APPCRANE_IDENTITY_SECRET, now = Date.now() } = {}) {
  const get = reader(req);
  const v3 = get('x-appcrane-identity-sig-v3'); const sig = v3 || get('x-appcrane-identity-sig-v2');
  if (!sig && !SIGNED.some((n) => n !== 'x-appcrane-auth-via' && get(n))) return null;
  if (!secret) throw new AppCraneError('APPCRANE_IDENTITY_SECRET is not set, so nobody can be verified. AppCrane sets it on deploy; on your computer use crane dev.', 500, 'NOT_CONFIGURED');
  const ts = get('x-appcrane-identity-ts');
  const bad = () => new AppCraneError('This request does not carry an identity AppCrane signed.', 401, 'IDENTITY_INVALID');
  if (!sig || !/^\d{1,12}$/.test(ts)) throw bad();
  const want = Buffer.from(v3 ? sign(secret, 'v3', ts, SIGNED_V3, get) : sign(secret, 'v2', ts, SIGNED, get)); const got = Buffer.from(sig);
  if (want.length !== got.length || !timingSafeEqual(want, got)) throw bad();
  const age = Math.floor(now / 1000) - Number(ts);
  if (age > MAX_AGE_SEC || age < -60) throw new AppCraneError('The signed identity is too old.', 401, 'IDENTITY_EXPIRED');
  const id = get('x-appcrane-user-id');
  if (!/^\d+$/.test(id)) throw bad();
  let name = get('x-appcrane-user-name');
  try { name = decodeURIComponent(name); } catch { /* as sent */ }
  const via = get('x-appcrane-auth-via') || 'session'; const view = /^view-as:(\d+)$/.exec(via);
  return {
    id, email: get('x-appcrane-user-email') || get('x-appcrane-user'), name,
    role: get('x-appcrane-app-role') in RANK ? get('x-appcrane-app-role') : 'none',
    isAdmin: get('x-appcrane-is-admin') === '1',
    roles: get('x-appcrane-app-roles').split(',').map((r) => r.trim()).filter(Boolean),
    via: view ? 'view-as' : via, viewedBy: view ? view[1] : null,
    authTime: v3 && /^\d+$/.test(get('x-appcrane-auth-time')) ? Number(get('x-appcrane-auth-time')) : null,
    mfa: v3 ? get('x-appcrane-auth-mfa') || 'none' : null,
  };
}

/** The same, but throws 401 when there is nobody. */
export function requireUser(req, opts) {
  const u = currentUser(req, opts);
  if (!u) throw new AppCraneError('Sign in through AppCrane first.', 401, 'NO_USER');
  return u;
}

/** atLeast(user, 'admin') is true for an admin and for an owner. */
export const atLeast = (user, role) => (RANK[user?.role] ?? 0) >= (RANK[role] ?? Infinity);

function endpoint(path) {
  const base = process.env.CRANE_INTERNAL_URL; const token = process.env.APPCRANE_SERVICE_TOKEN;
  if (!base || !token) throw new AppCraneError('CRANE_INTERNAL_URL and APPCRANE_SERVICE_TOKEN are not set. AppCrane sets them on deploy; on your computer use crane dev.', 500, 'NOT_CONFIGURED');
  return { url: base.replace(/\/+$/, '') + path, token };
}

async function call(method, path, body, headers = {}) {
  const { url, token } = endpoint(path);
  const res = await fetch(url, {
    method, signal: AbortSignal.timeout(30_000),
    headers: { 'X-AppCrane-Service-Token': token, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new AppCraneError(data?.error?.message || `AppCrane answered ${res.status}`, res.status, data?.error?.code || 'FAILED');
  return data;
}

/** { to, subject, text, html?, replyTo?, idempotencyKey?, attachments? }. `to` must be a user of this AppCrane. */
export const sendEmail = (mail) => call('POST', '/api/service/email', mail);

/** Post to a Slack or Teams destination the app's owner added in its settings. */
export const sendChat = (destination, text, { title } = {}) => call('POST', '/api/service/chat', { destination, text, title });

/** Record what somebody did: audit(req, 'invoice.paid', { targets, metadata }). Pass null as req when the app did it. */
export function audit(req, action, { targets, metadata, context, actor, occurredAt, idempotencyKey } = {}) {
  let identity;
  if (req) {
    const get = reader(req); identity = {};
    for (const n of [...SIGNED_V3, 'x-appcrane-identity-ts', 'x-appcrane-identity-sig-v2', 'x-appcrane-identity-sig-v3']) if (get(n)) identity[n] = get(n);
    if (!Object.keys(identity).length) identity = undefined;
  }
  return call('POST', '/api/service/audit/events', { action, targets, metadata, context, actor, occurred_at: occurredAt, idempotency_key: idempotencyKey, identity });
}

/** Tasks people see in their AppCrane list. create({ subject, requester_email, assignee_email, body?, url?, due_date?, external_ref? }) */
export const tasks = {
  create: async (task) => (await call('POST', '/api/service/tasks', task)).task,
  list: async (query = {}) => (await call('GET', `/api/service/tasks?${new URLSearchParams(query)}`)).tasks,
  get: async (id) => (await call('GET', `/api/service/tasks/${encodeURIComponent(id)}`)).task,
  setStatus: async (id, status) => (await call('PATCH', `/api/service/tasks/${encodeURIComponent(id)}`, { status })).task,
  comment: async (id, body) => (await call('POST', `/api/service/tasks/${encodeURIComponent(id)}/comments`, { body })).comment,
};

/** Call an outside API through a platform connection: connection('github', '/repos/acme/web/issues'). Returns the Response. */
export function connection(name, path = '/', init = {}) {
  const { url, token } = endpoint(`/api/service/connections/${encodeURIComponent(name)}${path.startsWith('/') ? '' : '/'}${path}`);
  const headers = new Headers(init.headers); headers.set('X-AppCrane-Service-Token', token);
  return fetch(url, { ...init, headers });
}
