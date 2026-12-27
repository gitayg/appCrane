// Calls to Microsoft's Bot Connector: the token, posting and changing a card,
// and reading who a Teams account is. No SDK: these are six small requests.

import { ChatError } from '../chatNotify.js';
import { botCredentials } from './config.js';

const TIMEOUT_MS = 10_000;
// Where Teams' own connector lives. The bot token goes only to these hosts,
// whatever serviceUrl an activity names.
const HOSTS = [/^smba\.trafficmanager\.net$/, /^smba\.infra\.gcc\.teams\.microsoft\.com$/, /^[a-z0-9-]+\.botframework\.com$/];

let doFetch = (...a) => fetch(...a);
let token = null; // { value, until, for }
export function _setConnectorFetchForTests(fn) { doFetch = fn || ((...a) => fetch(...a)); token = null; }
export function forgetToken() { token = null; }

export function checkServiceUrl(raw) {
  let u;
  try { u = new URL(String(raw || '')); } catch { throw new ChatError('Teams sent no usable service address'); }
  if (u.protocol !== 'https:' || u.username || u.password || (u.port && u.port !== '443') || u.search || u.hash || !HOSTS.some((h) => h.test(u.hostname))) {
    throw new ChatError('Teams sent a service address that is not Microsoft\'s');
  }
  return u.href.replace(/\/+$/, '');
}

async function request(url, init) {
  try {
    return await doFetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
  } catch (e) {
    throw Object.assign(new ChatError(`Microsoft did not answer: ${e.name === 'TimeoutError' ? 'timed out' : 'connection failed'}`, 502, 'TEAMS_UNREACHABLE'), { retry: true });
  }
}

/** A fresh token for these credentials. Throws a ChatError that says what is wrong with them. */
export async function fetchToken({ appId, tenantId, secret }) {
  const res = await request(`https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: appId, client_secret: secret, scope: 'https://api.botframework.com/.default' }).toString(),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) {
    const code = /AADSTS\d+/.exec(String(body.error_description || ''))?.[0];
    const why = { AADSTS7000215: 'the client secret is wrong (copy the secret\'s value, not its id)', AADSTS7000222: 'the client secret has expired', AADSTS700016: 'there is no such application in this tenant', AADSTS90002: 'there is no such tenant' }[code];
    throw Object.assign(new ChatError(`Microsoft refused the bot's sign-in: ${why || code || `HTTP ${res.status}`}`, 400, 'TEAMS_BOT_REFUSED'), { retry: res.status >= 500 });
  }
  return { value: body.access_token, until: Date.now() + (Number(body.expires_in) || 3600) * 1000 - 300_000 };
}

async function bearer(db) {
  const cred = botCredentials(db);
  const key = `${cred.appId}:${cred.tenantId}`;
  if (!token || token.for !== key || Date.now() > token.until) token = { ...(await fetchToken(cred)), for: key };
  return token.value;
}

async function call(db, serviceUrl, method, path, body) {
  const base = checkServiceUrl(serviceUrl);
  const res = await request(`${base}${path}`, {
    method, headers: { Authorization: `Bearer ${await bearer(db)}`, ...(body && { 'Content-Type': 'application/json' }) }, ...(body && { body: JSON.stringify(body) }),
  });
  if (res.status === 401) token = null;
  if (!res.ok) {
    const gone = res.status === 403 || res.status === 404;
    throw Object.assign(new ChatError(`Teams refused the request (HTTP ${res.status})${gone ? '; the bot may have been removed from the team' : ''}`, 502, 'TEAMS_REFUSED'), { retry: res.status === 429 || res.status >= 500, status_code: res.status });
  }
  return res.json().catch(() => ({}));
}

const seg = encodeURIComponent;
const message = (content) => ({ type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content }] });

/** Start a post in a channel. Returns { conversationId, activityId }. */
export async function postCard(db, row, content) {
  const { appId, tenantId } = botCredentials(db);
  const r = await call(db, row.bot_service_url, 'POST', '/v3/conversations', {
    isGroup: true, bot: { id: `28:${appId}` }, tenantId,
    channelData: { channel: { id: row.bot_channel_id }, tenant: { id: tenantId } }, activity: message(content),
  });
  return { conversationId: r.id || null, activityId: r.activityId || null };
}

export const updateCard = (db, serviceUrl, conversationId, activityId, content) =>
  call(db, serviceUrl, 'PUT', `/v3/conversations/${seg(conversationId)}/activities/${seg(activityId)}`, { ...message(content), id: activityId });

export const reply = (db, serviceUrl, conversationId, text) =>
  call(db, serviceUrl, 'POST', `/v3/conversations/${seg(conversationId)}/activities`, { type: 'message', text });

export const member = (db, serviceUrl, conversationId, userId) =>
  call(db, serviceUrl, 'GET', `/v3/conversations/${seg(conversationId)}/members/${seg(userId)}`);

/** { team, channel } names; either may be null. General has no name of its own. */
export async function placeNames(db, serviceUrl, teamId, channelId) {
  const team = await call(db, serviceUrl, 'GET', `/v3/teams/${seg(teamId)}`).catch(() => ({}));
  const list = await call(db, serviceUrl, 'GET', `/v3/teams/${seg(teamId)}/conversations`).catch(() => ({}));
  const c = (list.conversations || []).find((x) => x.id === channelId);
  return { team: team.name || null, channel: c ? c.name || 'General' : null };
}
