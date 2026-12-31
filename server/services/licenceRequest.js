// "Upgrade" on the licence card: ask the AppCrane project for a licence and turn
// it on by itself once it is approved. The request goes to the licence service
// (trial.appcrane.dev) with this server's install ID and what the admin typed;
// the licence is signed elsewhere, by a person's approval, and fetched from there.
//
// What comes back is trusted no more than a pasted key: checkLicence verifies it
// offline against the keys in this build and this install ID, and a trial key is
// refused, so the service can only ever hand over a licence the owner signed.
//
// The pick-up token is made here and only its SHA-256 is sent with the request.
// It and the form's contents sit in settings 'pro_licence_request' (hidden from
// the settings API); it is worth no more than the licence stored next to it.

import crypto from 'node:crypto';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import log from '../utils/logger.js';
import { logAudit } from '../middleware/audit.js';
import { installId } from './installCheckin.js';
import { LICENCE_CONTACT_URL } from './appLimit.js';
import { checkLicence, loadPro, LICENCE_SETTING } from '../pro/index.js';

export const REQUEST_SETTING = 'pro_licence_request';
export const POLL_MS = 10 * 60 * 1000;
const GIVE_UP_MS = 60 * 24 * 60 * 60 * 1000;
const TIMEOUT_MS = 10_000;
const MAX_ANSWER = 32 * 1024;
const EMAIL_RE = /^[^\s@"<>,;]+@[^\s@"<>,;]+\.[^\s@"<>,;]+$/;
export const PLANS = ['pro', 'unlimited'];
export const BILLING = ['yearly', 'monthly'];

const serviceUrl = () => (process.env.APPCRANE_LICENCE_URL || 'https://trial.appcrane.dev').replace(/\/+$/, '');
const unavailable = () => new AppError(`The licence service could not be reached. Ask for a licence with the contact form instead: ${LICENCE_CONTACT_URL}`, 502, 'LICENCE_SERVICE_UNAVAILABLE');

function readRequest() {
  try { return JSON.parse(getDb().prepare('SELECT value FROM settings WHERE key = ?').get(REQUEST_SETTING)?.value || 'null'); } catch (_) { return null; }
}

/** Put one settings row; with null, take it out. */
function put(key, value) {
  if (value === null) return getDb().prepare('DELETE FROM settings WHERE key = ?').run(key);
  return getDb().prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`).run(key, value);
}
const save = (r) => put(REQUEST_SETTING, r && JSON.stringify(r));

/** What the card shows: never the token. */
export function licenceRequestView() {
  const r = readRequest();
  return r && { status: r.status, company: r.company, email: r.email, plan: r.plan, billing: r.billing, requested_at: r.requested_at, confirm: r.status === 'pending' && !!r.confirm };
}

/** Forget the request: it was cancelled, or a licence was pasted or removed by hand. */
export const clearLicenceRequest = () => save(null).changes > 0;

async function answerOf(res) {
  const text = await res.text();
  if (text.length > MAX_ANSWER) return {};
  try { return JSON.parse(text) || {}; } catch (_) { return {}; }
}

export async function requestLicence(user, body, version) {
  const str = (v) => (typeof v === 'string' ? v.trim() : '');
  const company = str(body?.company);
  const email = str(body?.email);
  const note = str(body?.note);
  if (company.length < 2 || company.length > 100) throw new AppError('Enter your company name (2 to 100 characters).', 400, 'VALIDATION');
  if (!email || email.length > 254 || !EMAIL_RE.test(email)) throw new AppError('Enter a valid e-mail address.', 400, 'VALIDATION');
  if (!PLANS.includes(body.plan)) throw new AppError(`plan must be ${PLANS.join(' or ')}`, 400, 'VALIDATION');
  if (!BILLING.includes(body.billing)) throw new AppError(`billing must be ${BILLING.join(' or ')}`, 400, 'VALIDATION');
  if (note.length > 500) throw new AppError('The note can be at most 500 characters.', 400, 'VALIDATION');
  if (readRequest()?.status === 'pending') throw new AppError('A licence request is already waiting for an answer. Cancel it first to send another.', 409, 'LICENCE_REQUEST_PENDING');

  const token = crypto.randomBytes(32).toString('base64url');
  let res;
  try {
    res = await fetch(`${serviceUrl()}/v1/licence/request`, {
      method: 'POST', redirect: 'error', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ install_id: installId(), company, email, plan: body.plan, billing: body.billing, note, version, pickup_hash: crypto.createHash('sha256').update(token).digest('hex') }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (_) { throw unavailable(); }
  if (res.status !== 202) {
    const { error } = await answerOf(res).catch(() => ({}));
    if (res.status >= 400 && res.status < 500 && res.status !== 404) throw new AppError(typeof error === 'string' ? error.slice(0, 300) : `The licence service refused the request (HTTP ${res.status}).`, 400, 'LICENCE_REQUEST_REFUSED');
    throw unavailable();
  }
  // confirm: the service e-mailed a link to `email`; it passes the request on once that is opened.
  const { confirm } = await answerOf(res).catch(() => ({}));
  save({ status: 'pending', confirm: confirm === true, token, company, email, plan: body.plan, billing: body.billing, requested_at: new Date().toISOString(), requested_by: user.id });
  logAudit(user.id, null, 'pro-licence-requested', { company, plan: body.plan, billing: body.billing });
  return licenceRequestView();
}

let checking = null;
/** Ask once for the answer. Returns 'none' | 'pending' | 'declined' | 'expired' | 'installed' | 'refused' | 'unreachable'. Never throws. */
export function checkLicenceRequest(deps) {
  checking ??= check(deps).catch((e) => { log.warn(`[licence] request check failed: ${e.message}`); return 'unreachable'; }).finally(() => { checking = null; });
  return checking;
}

async function check({ now = Date.now(), onInstalled } = {}) {
  const r = readRequest();
  if (r?.status !== 'pending') return 'none';
  if (now - Date.parse(r.requested_at) > GIVE_UP_MS) { save({ ...r, status: 'expired', token: null }); return 'expired'; }
  let answer;
  try {
    const res = await fetch(`${serviceUrl()}/v1/licence/status`, { redirect: 'error', headers: { Authorization: `Bearer ${r.token}` }, signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (res.status !== 200) return 'unreachable';
    answer = await answerOf(res);
  } catch (_) { return 'unreachable'; }
  // Cancelled, or answered by a pasted key, while the call was out.
  if (readRequest()?.token !== r.token) return 'none';
  if (answer.status === 'declined') { save({ ...r, status: 'declined', token: null }); return 'declined'; }
  if (answer.status === 'expired') { save({ ...r, status: 'expired', token: null }); return 'expired'; }
  if (answer.status !== 'approved') {
    if (!!r.confirm !== (answer.confirm === true)) save({ ...r, confirm: answer.confirm === true });
    return 'pending';
  }

  const v = checkLicence(answer.licence);
  if (!v.valid || v.trial) {
    log.warn(`[licence] the licence for this server was not accepted: ${v.valid ? 'it is a trial' : v.reason}`);
    return 'refused';
  }
  getDb().transaction(() => { put(LICENCE_SETTING, answer.licence.trim()); clearLicenceRequest(); })();
  logAudit(r.requested_by, null, 'pro-licence-set', { licensee: v.licensee, features: v.features, expires_at: v.expires_at, via: 'licence request' });
  await loadPro();
  log.info(`[licence] licence for ${v.licensee} is on, valid until ${v.expires_at}`);
  if (onInstalled) await onInstalled();
  return 'installed';
}

let timer = null;
/** Every 10 minutes while a request is waiting; no call at all otherwise. */
export function startLicenceRequestWatch(deps) {
  if (timer) return;
  timer = setInterval(() => { void checkLicenceRequest(deps); }, POLL_MS);
  timer.unref();
}
