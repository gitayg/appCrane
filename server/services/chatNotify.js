// Slack and Teams messages from hosted apps (v2.183.0).
//
// An app owner registers a named destination: a Slack incoming webhook, or a
// Teams channel webhook (a Workflows "post to a channel when a webhook request is
// received" URL, or a legacy Office 365 connector URL). The app then posts
//   POST {CRANE_INTERNAL_URL}/api/service/chat  { destination, text, title? }
// with its service token (routes/serviceApi.js). AppCrane's own server makes the
// HTTPS call, so the app needs no outbound internet access.
//
// - The URL is the credential (anyone holding it can post to the channel), so
//   it is stored encrypted (url_enc, keyRotation/registry.js) and never returned;
//   the API shows only its host.
// - Only Slack's and Microsoft's webhook hosts are accepted, over https, so a
//   destination cannot be used to make AppCrane call anything else; redirects
//   are refused.
// - Every message ends with a line naming the app, as app e-mail does, so an app
//   cannot pass itself off as a person or as another app.
// - At most RATE_PER_MINUTE messages per app per minute; each send is counted on
//   the row (last_sent_at, last_status, sent_count). The owner's changes are
//   audited by the route.

import { getDb } from '../db.js';
import { encrypt, decrypt } from './encryption.js';

export const RATE_PER_MINUTE = 30;
export const MAX_TEXT = 4000;
export const MAX_TITLE = 200;
export const MAX_DESTINATIONS = 20;
const SEND_TIMEOUT_MS = 10_000;
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;

export class ChatError extends Error {
  constructor(message, status = 400, code = 'VALIDATION') { super(message); this.status = status; this.code = code; }
}

const SLACK_HOSTS = ['hooks.slack.com'];
const TEAMS_SUFFIXES = ['.webhook.office.com', '.logic.azure.com', '.api.powerplatform.com'];

/** { host } for an acceptable webhook URL of this kind; throws ChatError otherwise. */
export function checkWebhookUrl(kind, raw) {
  if (kind !== 'slack' && kind !== 'teams') throw new ChatError('kind must be slack or teams');
  let u;
  try { u = new URL(String(raw || '').trim()); } catch { throw new ChatError('url is not a valid URL'); }
  if (u.protocol !== 'https:') throw new ChatError('url must use https');
  if (u.username || u.password) throw new ChatError('url must not carry a user name or password');
  if (u.port && u.port !== '443') throw new ChatError('url must use the standard https port');
  const host = u.hostname.toLowerCase();
  const ok = kind === 'slack'
    ? SLACK_HOSTS.includes(host) && u.pathname.startsWith('/services/') && u.pathname.length > 20
    : TEAMS_SUFFIXES.some((s) => host.endsWith(s) && host.length > s.length) && u.pathname.length > 1;
  if (!ok) {
    throw new ChatError(kind === 'slack'
      ? 'A Slack destination must be an incoming webhook URL on https://hooks.slack.com/services/...'
      : 'A Teams destination must be a channel webhook URL from a Teams Workflow (*.logic.azure.com or *.api.powerplatform.com) or an Office 365 connector (*.webhook.office.com)');
  }
  return { host, href: u.href };
}

export function checkName(name) {
  const n = String(name || '').trim().toLowerCase();
  if (!NAME_RE.test(n)) throw new ChatError('name must be 1-40 lowercase letters, digits or hyphens, starting with a letter or digit');
  return n;
}

export function publicView(row) {
  return {
    id: row.id, name: row.name, kind: row.kind, host: row.url_host,
    created_at: row.created_at, last_sent_at: row.last_sent_at, last_status: row.last_status, sent_count: row.sent_count,
  };
}

export function listDestinations(appId, db = getDb()) {
  return db.prepare('SELECT * FROM app_chat_destinations WHERE app_id = ? ORDER BY name').all(appId);
}

export function createDestination({ appId, name, kind, url, userId }, db = getDb()) {
  const n = checkName(name);
  const { host, href } = checkWebhookUrl(kind, url);
  const { c } = db.prepare('SELECT COUNT(*) c FROM app_chat_destinations WHERE app_id = ?').get(appId);
  if (c >= MAX_DESTINATIONS) throw new ChatError(`An app can have at most ${MAX_DESTINATIONS} chat destinations`, 409, 'LIMIT');
  if (db.prepare('SELECT 1 FROM app_chat_destinations WHERE app_id = ? AND name = ?').get(appId, n)) {
    throw new ChatError(`This app already has a destination named ${n}`, 409, 'DUPLICATE');
  }
  const id = db.prepare('INSERT INTO app_chat_destinations (app_id, name, kind, url_enc, url_host, created_by) VALUES (?, ?, ?, ?, ?, ?)')
    .run(appId, n, kind, encrypt(href), host, userId ?? null).lastInsertRowid;
  return db.prepare('SELECT * FROM app_chat_destinations WHERE id = ?').get(id);
}

export function deleteDestination(appId, id, db = getDb()) {
  const row = db.prepare('SELECT * FROM app_chat_destinations WHERE id = ? AND app_id = ?').get(id, appId);
  if (!row) throw new ChatError('No such chat destination for this app', 404, 'NOT_FOUND');
  db.prepare('DELETE FROM app_chat_destinations WHERE id = ?').run(id);
  return row;
}

/** The body each service expects. Teams takes an Adaptive Card, which both Workflows and connectors accept. */
export function buildPayload(kind, { title, text, footer }) {
  if (kind === 'slack') {
    const body = `${title ? `*${title}*\n` : ''}${text}\n_${footer}_`;
    return { text: body };
  }
  const blocks = [];
  if (title) blocks.push({ type: 'TextBlock', text: title, weight: 'Bolder', size: 'Medium', wrap: true });
  blocks.push({ type: 'TextBlock', text, wrap: true });
  blocks.push({ type: 'TextBlock', text: footer, isSubtle: true, size: 'Small', wrap: true });
  return {
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      content: { $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body: blocks },
    }],
  };
}

const sent = new Map(); // appId -> timestamps (ms) in the last minute
function rateLimited(appId, now = Date.now()) {
  const recent = (sent.get(appId) || []).filter((t) => now - t < 60_000);
  sent.set(appId, recent);
  if (recent.length >= RATE_PER_MINUTE) return true;
  recent.push(now);
  return false;
}
export function _resetRateForTests() { sent.clear(); }

/**
 * Post one message for an app. Resolves { status } on success; throws ChatError
 * (404 unknown destination, 400 bad message, 429 rate limit, 502 the service
 * refused or did not answer).
 */
export async function sendChat(app, { destination, text, title }, { fetchFn = fetch, db = getDb() } = {}) {
  const name = checkName(destination);
  const row = db.prepare('SELECT * FROM app_chat_destinations WHERE app_id = ? AND name = ?').get(app.id, name);
  if (!row) throw new ChatError(`This app has no chat destination named ${name}; its owner adds one in the app's settings`, 404, 'NO_DESTINATION');
  const t = typeof text === 'string' ? text.trim() : '';
  if (!t) throw new ChatError('text is required');
  if (t.length > MAX_TEXT) throw new ChatError(`text is longer than ${MAX_TEXT} characters`);
  const ti = typeof title === 'string' ? title.trim().slice(0, MAX_TITLE) : '';
  if (rateLimited(app.id)) throw new ChatError(`This app sent ${RATE_PER_MINUTE} chat messages in the last minute; try again shortly`, 429, 'CHAT_RATE_LIMITED');

  const url = decrypt(row.url_enc);
  checkWebhookUrl(row.kind, url); // the stored URL still has to pass, as it did when it was added
  const footer = `Sent by the app ${app.name} (${app.slug}) through AppCrane`;
  let status;
  try {
    const res = await fetchFn(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildPayload(row.kind, { title: ti, text: t, footer })),
      redirect: 'error',
      signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
    });
    status = res.status;
  } catch (e) {
    db.prepare("UPDATE app_chat_destinations SET last_sent_at = datetime('now'), last_status = ? WHERE id = ?").run('error', row.id);
    throw new ChatError(`${row.kind === 'slack' ? 'Slack' : 'Teams'} did not answer: ${e.name === 'TimeoutError' ? 'timed out' : 'connection failed'}`, 502, 'CHAT_SEND_FAILED');
  }
  db.prepare("UPDATE app_chat_destinations SET last_sent_at = datetime('now'), last_status = ?, sent_count = sent_count + ? WHERE id = ?")
    .run(String(status), status >= 200 && status < 300 ? 1 : 0, row.id);
  if (status < 200 || status >= 300) {
    throw new ChatError(`${row.kind === 'slack' ? 'Slack' : 'Teams'} refused the message (HTTP ${status}); the webhook may have been removed`, 502, 'CHAT_SEND_FAILED');
  }
  return { status, destination: row.name, kind: row.kind };
}
