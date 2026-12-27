// AppCrane's own alerts in Microsoft Teams (v2.203.0).
//
// A platform admin adds a Teams channel webhook (Settings > Teams alerts,
// routes/platformChat.js) and picks which events it gets. This is separate from
// chatNotify.js, where a hosted app posts its own messages: here only AppCrane
// writes, and only what everyone in the channel may read. So a message names the
// app, the environment and the person asking, and never carries a deploy error,
// a log line, a request's text or an intake answer: those stay with the app's
// owner and platform admins, behind the link.
//
// A channel is reached by a webhook, which can only be written to, or by the
// Teams bot (teamsBot/), whose cards can carry buttons that decide.
//
// - The webhook URL is the credential, so it is stored encrypted and only its
//   host is ever shown. checkWebhookUrl accepts Microsoft's hosts only.
// - sendPlatformAlert never throws and never waits: a Teams outage must not slow
//   or fail a deploy. A refused or unanswered send is tried again twice.
// - The same alert (event + key) goes out once per DEDUPE_MS, and a channel gets
//   at most RATE_PER_MINUTE messages a minute; what is left out is counted and
//   said in the next message.

import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { encrypt, decrypt } from './encryption.js';
import { ChatError, checkName, checkWebhookUrl } from './chatNotify.js';
import { serverName } from './mailServerName.js';
import { dashboardBaseUrl } from './vulnRequests.js';

export const PLATFORM_CHAT_EVENTS = Object.freeze({
  deploy_failed_production: { label: 'Production deploy failed', default: true },
  deploy_failed_sandbox: { label: 'Sandbox deploy failed', default: false },
  app_down: { label: 'App down, recovered or restarting in a loop', default: true },
  approval_waiting: { label: 'Approval waiting: production release, new app or capability', default: true },
  access_request: { label: 'Someone asked for access to an app', default: true },
});
export const EVENT_KEYS = Object.freeze(Object.keys(PLATFORM_CHAT_EVENTS));
export const MAX_CHANNELS = 10;
export const RATE_PER_MINUTE = 20;
export const DEDUPE_MS = 10 * 60_000;
const SEND_TIMEOUT_MS = 10_000;
let retryDelaysMs = [5_000, 30_000];

const safeEvents = (json) => {
  try { const v = JSON.parse(json); return Array.isArray(v) ? v.filter((e) => EVENT_KEYS.includes(e)) : []; } catch { return []; }
};

export function checkEvents(events) {
  if (events === undefined) return EVENT_KEYS.filter((k) => PLATFORM_CHAT_EVENTS[k].default);
  if (!Array.isArray(events) || !events.length) throw new ChatError('Pick at least one event for this channel');
  const bad = events.find((e) => !EVENT_KEYS.includes(e));
  if (bad !== undefined) throw new ChatError(`Unknown event ${JSON.stringify(bad)}. Events: ${EVENT_KEYS.join(', ')}`);
  return EVENT_KEYS.filter((k) => events.includes(k));
}

export function channelView(row) {
  return {
    id: row.id, name: row.name, kind: row.kind, host: row.url_host, events: safeEvents(row.events_json),
    created_at: row.created_at, last_sent_at: row.last_sent_at, last_status: row.last_status,
    last_error: row.last_error, sent_count: row.sent_count,
  };
}

export const usesBot = (row) => row.kind === 'teams-bot';
export const listChannels = (db = getDb()) => db.prepare('SELECT * FROM platform_chat_channels ORDER BY name').all();

export function getChannel(id, db = getDb()) {
  const row = db.prepare('SELECT * FROM platform_chat_channels WHERE id = ?').get(id);
  if (!row) throw new ChatError('No such Teams channel', 404, 'NOT_FOUND');
  return row;
}

export function createChannel({ name, url, events, userId }, db = getDb()) {
  const n = checkName(name);
  const { host, href } = checkWebhookUrl('teams', url);
  const ev = checkEvents(events);
  if (listChannels(db).length >= MAX_CHANNELS) throw new ChatError(`At most ${MAX_CHANNELS} Teams channels can be added`, 409, 'LIMIT');
  if (db.prepare('SELECT 1 FROM platform_chat_channels WHERE name = ?').get(n)) throw new ChatError(`There is already a channel named ${n}`, 409, 'DUPLICATE');
  const id = db.prepare("INSERT INTO platform_chat_channels (name, kind, url_enc, url_host, events_json, created_by) VALUES (?, 'teams', ?, ?, ?, ?)")
    .run(n, encrypt(href), host, JSON.stringify(ev), userId ?? null).lastInsertRowid;
  return getChannel(id, db);
}

export function setChannelEvents(id, events, db = getDb()) {
  const row = getChannel(id, db);
  if (events === undefined) throw new ChatError('events is required');
  db.prepare('UPDATE platform_chat_channels SET events_json = ? WHERE id = ?').run(JSON.stringify(eventsFor(row, events)), id);
  return getChannel(id, db);
}

/** A bot channel can be quiet; a webhook channel with nothing to post is removed instead. */
const eventsFor = (row, events) => (usesBot(row) && Array.isArray(events) && !events.length ? [] : checkEvents(events));

export function deleteChannel(id, db = getDb()) {
  const row = getChannel(id, db);
  db.prepare('DELETE FROM platform_chat_channels WHERE id = ?').run(id);
  return row;
}

// A TextBlock renders a subset of Markdown, so a name such as
// "[Sign in](https://evil.example)" would become a link in AppCrane's name.
export const plain = (s) => String(s ?? '').replace(/[\r\n\t]+/g, ' ').slice(0, 300).replace(/([\\`*[\]<])/g, '\\$1');

/** The Teams message: an Adaptive Card with a button to the page that acts on it. */
export function alertCard({ title, lines = [], url = null, button = 'Open in AppCrane', skipped = 0 }) {
  const body = [
    { type: 'TextBlock', text: plain(title), weight: 'Bolder', size: 'Medium', wrap: true },
    ...lines.filter(Boolean).map((l) => ({ type: 'TextBlock', text: plain(l), wrap: true, spacing: 'Small' })),
    ...(skipped ? [{ type: 'TextBlock', text: `${skipped} more alert${skipped === 1 ? ' was' : 's were'} not posted here because too many came at once.`, wrap: true, isSubtle: true }] : []),
    { type: 'TextBlock', text: plain(`AppCrane at ${serverName()}`), isSubtle: true, size: 'Small', wrap: true },
  ];
  return {
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      content: {
        $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body,
        ...(url && { actions: [{ type: 'Action.OpenUrl', title: button, url }] }),
      },
    }],
  };
}

const recent = new Map(); // `${event}:${key}` -> ms
const rate = new Map(); // channel id -> { times: ms[], skipped }
const pending = new Set();

function seenRecently(id, now) {
  for (const [k, t] of recent) if (now - t >= DEDUPE_MS) recent.delete(k);
  if (recent.has(id)) return true;
  recent.set(id, now);
  return false;
}

/** The number left out since the last message, or null when this one must wait. */
function takeSlot(channelId, now) {
  const r = rate.get(channelId) || { times: [], skipped: 0 };
  r.times = r.times.filter((t) => now - t < 60_000);
  rate.set(channelId, r);
  if (r.times.length >= RATE_PER_MINUTE) { r.skipped++; return null; }
  r.times.push(now);
  const { skipped } = r;
  r.skipped = 0;
  return skipped;
}

const wait = (ms) => new Promise((resolve) => { setTimeout(resolve, ms).unref?.(); });

/** One POST. { ok, retry, status, error } — never throws. */
async function post(url, payload, fetchFn) {
  try {
    checkWebhookUrl('teams', url); // the stored URL still has to pass, as it did when it was added
    const res = await fetchFn(url, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
      redirect: 'error', signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
    });
    if (res.status >= 200 && res.status < 300) return { ok: true, status: String(res.status), error: null };
    return { ok: false, retry: res.status === 429 || res.status >= 500, status: String(res.status), error: `Teams refused the message (HTTP ${res.status}); the webhook may have been removed` };
  } catch (e) {
    return { ok: false, retry: !(e instanceof ChatError), status: 'error', error: e instanceof ChatError ? e.message : `Teams did not answer: ${e.name === 'TimeoutError' ? 'timed out' : 'connection failed'}` };
  }
}

/** The same through the bot. subject: what the card's buttons decide, if anything. */
async function postByBot(row, payload, subject, db) {
  try {
    await (await import('./teamsBot/post.js')).postToBotChannel(row, { subject, content: payload.attachments[0].content }, db);
    return { ok: true, status: '200', error: null };
  } catch (e) {
    return { ok: false, retry: e.retry === true, status: 'error', error: e.message };
  }
}

async function deliver(row, payload, { db, fetchFn, retries = retryDelaysMs, subject = null }) {
  const bot = usesBot(row);
  let url;
  try { url = bot ? null : decrypt(row.url_enc); } catch { url = null; }
  let r = url || bot ? null : { ok: false, retry: false, status: 'error', error: 'The stored webhook URL could not be read; add the channel again' };
  for (let i = 0; (url || bot) && !r?.ok; i++) {
    r = bot ? await postByBot(row, payload, subject, db) : await post(url, payload, fetchFn);
    if (r.ok || !r.retry || i >= retries.length) break;
    await wait(retries[i]);
  }
  db.prepare("UPDATE platform_chat_channels SET last_sent_at = datetime('now'), last_status = ?, last_error = ?, sent_count = sent_count + ? WHERE id = ?")
    .run(r.status, r.error, r.ok ? 1 : 0, row.id);
  if (!r.ok) log.warn(`[teams] alert to channel ${row.name} not delivered: ${r.error}`);
  return r;
}

/**
 * Post one alert to every channel that takes `event`. Returns at once with the
 * number of channels it is going to. `key` names the occurrence, so a second
 * call for the same one is dropped. `subject` ({ kind, id }, teamsBot/cards.js)
 * gives a channel the bot is in a card whose buttons decide it.
 */
export function sendPlatformAlert(event, { key, ...message }, { db = getDb(), fetchFn = fetch, now = Date.now() } = {}) {
  try {
    if (!EVENT_KEYS.includes(event)) throw new Error(`unknown event ${event}`);
    const channels = listChannels(db).filter((c) => safeEvents(c.events_json).includes(event));
    if (!channels.length) return 0;
    if (key && seenRecently(`${event}:${key}`, now)) return 0;
    let going = 0;
    for (const c of channels) {
      const skipped = takeSlot(c.id, now);
      if (skipped === null) continue;
      going++;
      const p = deliver(c, alertCard({ ...message, skipped }), { db, fetchFn, subject: message.subject })
        .catch((e) => log.warn(`[teams] alert to channel ${c.name} failed: ${e.message}`))
        .finally(() => pending.delete(p));
      pending.add(p);
    }
    return going;
  } catch (e) {
    log.warn(`[teams] alert ${event} skipped: ${e.message}`);
    return 0;
  }
}

/** "Send a test" for one channel: one try, and the caller hears the outcome. */
export async function sendTestAlert(id, { db = getDb(), fetchFn = fetch } = {}) {
  const row = getChannel(id, db);
  const r = await deliver(row, alertCard({
    title: 'Test message from AppCrane',
    lines: ['This channel is set up. It gets:', ...safeEvents(row.events_json).map((e) => PLATFORM_CHAT_EVENTS[e].label)],
    url: `${dashboardBaseUrl()}/settings#mail`,
  }), { db, fetchFn, retries: [] });
  if (!r.ok) throw new ChatError(r.error, 502, 'CHAT_SEND_FAILED');
  return getChannel(id, db);
}

export const appPageUrl = (slug) => `${dashboardBaseUrl()}/app?slug=${encodeURIComponent(slug)}`;
export const appLabel = (app) => (app.name && app.name !== app.slug ? `${app.name} (${app.slug})` : app.slug);

/** Tests: wait for sends in flight, forget dedupe and rate state, replace the retry waits. */
export const _settled = () => Promise.all([...pending]);
export function _resetForTests({ retryDelays } = {}) {
  recent.clear();
  rate.clear();
  if (retryDelays) retryDelaysMs = retryDelays;
}
