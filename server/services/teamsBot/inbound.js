// What Teams tells the bot (POST /api/teams-bot/messages, checked by verify.js):
// it was added to or removed from a team, someone mentioned it in a channel, or
// someone pressed a button.
//
// A button is only a claim about who pressed it, so every press is worked out
// again here: the person must be a member of the configured tenant (not a guest
// of it, not anonymous), their Teams account's sign-in name or address must be
// that of exactly one active person in AppCrane, and the decision then runs
// through the same service as the dashboard, which reads their role now.
// What the card's data says (kind, id, decision) is treated as typed by them.

import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { AppError } from '../../utils/errors.js';
import { logAudit } from '../../middleware/audit.js';
import { ChatError } from '../chatNotify.js';
import { MAX_CHANNELS } from '../platformChat.js';
import { approveRequest, rejectRequest } from '../productionApproval.js';
import { decideAccess } from '../accessDecision.js';
import { botRow } from './config.js';
import { checkServiceUrl, member, placeNames, reply } from './connector.js';
import { decisionCard, decideUrl, goneCard } from './cards.js';
import { refreshCards } from './post.js';

let answerWithinMs = 8_000; // Teams gives up on a press after a few seconds more
export function _setAnswerWithinForTests(ms) { answerWithinMs = ms; }

const tenantOf = (a) => String(a.channelData?.tenant?.id || a.conversation?.tenantId || '').toLowerCase();
const card = (value) => ({ statusCode: 200, type: 'application/vnd.microsoft.card.adaptive', value });
const say = (value) => ({ statusCode: 200, type: 'application/vnd.microsoft.activity.message', value });

/** The AppCrane person behind a Teams account. Throws an AppError that says why there is none. */
export async function personFor(db, activity, tenantId) {
  const no = (m) => new AppError(m, 403, 'FORBIDDEN');
  const oid = activity.from?.aadObjectId;
  if (!oid || !activity.from?.id) throw no('Teams did not say who you are.');
  // The team's roster: a reply's conversation id carries the message it hangs under.
  const m = await member(db, activity.serviceUrl, activity.channelData?.team?.id || activity.conversation.id, activity.from.id);
  const same = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();
  if (!same(m.aadObjectId || m.objectId, oid) || !same(m.tenantId, tenantId) || ['guest', 'anonymous'].includes(String(m.userRole || '').toLowerCase())) {
    throw no('Only people from this company can decide here.');
  }
  const names = [...new Set([m.userPrincipalName, m.email].map((x) => String(x || '').trim().toLowerCase()).filter((x) => x.includes('@')))];
  const people = names.length ? db.prepare(`SELECT * FROM users WHERE active = 1 AND COALESCE(kind, 'human') = 'human' AND lower(trim(email)) IN (${names.map(() => '?').join(', ')})`).all(...names) : [];
  if (people.length !== 1) throw no('Your Teams account does not match one AppCrane account. Decide it in AppCrane instead.');
  return people[0];
}

async function decide(db, activity, tenantId, bot) {
  const { kind, id, decision, note } = activity.value?.action?.data || {};
  const ref = Number(id);
  if (activity.value?.action?.verb !== 'appcrane-decide' || !['release', 'access'].includes(kind) || !Number.isInteger(ref) || ref <= 0) return say('AppCrane does not know this button.');
  const before = decisionCard(kind, ref, db);
  if (!before) return card(goneCard());
  const { app } = before;
  const user = await personFor(db, activity, tenantId);
  const reason = typeof note === 'string' ? note : '';
  const audit = (outcome) => logAudit(user.id, app.id, 'teams-bot-decision', { kind, id: ref, decision, outcome, teams_user: activity.from.aadObjectId });
  try {
    if (kind === 'access') await decideAccess({ db, app, user, requestId: ref, decision, reason, via: 'teams' });
    else if (decision === 'reject') rejectRequest({ db, app, user, requestId: ref, note: reason || null });
    else if (decision === 'approve') {
      // Approving a release asks for a recent sign-in, which a press in Teams is
      // not. A platform admin can decide that it is enough (direct_release).
      if (bot.direct_release !== 1) return say(`Approve this one in AppCrane: ${decideUrl('release', app.slug, ref)}`);
      const out = await approveRequest({ db, app, user, requestId: ref });
      if (out.error) throw out.error;
    } else return say('AppCrane does not know this button.');
    audit('done');
  } catch (e) {
    audit(e.code || 'error');
    if (!(e instanceof AppError)) throw e;
    // Already decided by someone else: show that rather than an error.
    if (!['ALREADY_DECIDED', 'REQUEST_NOT_PENDING'].includes(e.code)) return say(e.message);
  }
  return card((decisionCard(kind, ref, db) || { content: goneCard() }).content);
}

/** The press's answer, in time. A slow release check goes on; the card changes when it is done. */
async function onPress(db, activity, tenantId, bot) {
  const data = activity.value?.action?.data || {};
  const work = decide(db, activity, tenantId, bot).catch((e) => {
    if (e instanceof AppError || e instanceof ChatError) return say(e.message);
    log.error(`[teams-bot] press failed: ${e.stack || e.message}`);
    return say('That did not work. Try it in AppCrane.');
  });
  const after = () => refreshCards({ kind: String(data.kind), id: Number(data.id) }, db).catch((e) => log.warn(`[teams-bot] ${e.message}`));
  let clock;
  const slow = new Promise((r) => { clock = setTimeout(() => r(null), answerWithinMs); });
  const first = await Promise.race([work, slow]);
  clearTimeout(clock);
  const later = work.then(after);
  return { body: first || say('AppCrane is working on it. This card changes when it is done.'), later };
}

const slugName = (s) => s.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 34).replace(/-+$/, '') || 'teams';

/** Remember a channel, with every alert off: being in a channel does not decide what it hears. */
async function addChannel(db, activity, channelId) {
  const teamId = activity.channelData?.team?.id;
  if (!teamId || !channelId) return null;
  const known = db.prepare('SELECT * FROM platform_chat_channels WHERE bot_channel_id = ?').get(channelId);
  if (known) { db.prepare('UPDATE platform_chat_channels SET bot_service_url = ? WHERE id = ?').run(activity.serviceUrl, known.id); return known; }
  if (db.prepare('SELECT COUNT(*) n FROM platform_chat_channels').get().n >= MAX_CHANNELS) return null;
  const names = await placeNames(db, activity.serviceUrl, teamId, channelId);
  const base = slugName([names.team || activity.channelData.team.name, names.channel].filter(Boolean).join('-'));
  let name = base;
  for (let i = 2; db.prepare('SELECT 1 FROM platform_chat_channels WHERE name = ?').get(name); i++) name = `${base}-${i}`;
  db.prepare(`INSERT INTO platform_chat_channels (name, kind, url_host, events_json, bot_service_url, bot_team_id, bot_channel_id) VALUES (?, 'teams-bot', 'AppCrane bot', '[]', ?, ?, ?)
    ON CONFLICT(bot_channel_id) WHERE bot_channel_id IS NOT NULL DO NOTHING`).run(name, activity.serviceUrl, teamId, channelId);
  logAudit(null, null, 'teams-bot-channel-add', { name, team: names.team }, 'system');
  return db.prepare('SELECT * FROM platform_chat_channels WHERE bot_channel_id = ?').get(channelId);
}

function removeTeam(db, teamId) {
  const n = db.prepare("DELETE FROM platform_chat_channels WHERE kind = 'teams-bot' AND bot_team_id = ?").run(teamId).changes;
  if (n) logAudit(null, null, 'teams-bot-team-remove', { channels: n }, 'system');
}

/** Returns { body } to answer with, or {} for an empty 200. The caller has verified the sender. */
export async function handleActivity(activity, db = getDb()) {
  const bot = botRow(db);
  if (!bot) return {};
  checkServiceUrl(activity.serviceUrl);
  if (tenantOf(activity) !== bot.tenant_id) { log.warn('[teams-bot] ignored an activity from another tenant'); return {}; }
  db.prepare("UPDATE teams_bot SET last_heard_at = datetime('now') WHERE id = 1").run();

  if (activity.type === 'invoke') return activity.name === 'adaptiveCard/action' ? onPress(db, activity, bot.tenant_id, bot) : {};
  const teamId = activity.channelData?.team?.id;
  const isBot = (list) => (list || []).some((m) => m.id === `28:${bot.app_id}`);
  if (activity.type === 'installationUpdate' && teamId) {
    if (String(activity.action).startsWith('remove')) removeTeam(db, teamId);
    else await addChannel(db, activity, activity.channelData.settings?.selectedChannel?.id || activity.channelData.channel?.id || teamId);
  } else if (activity.type === 'conversationUpdate' && teamId) {
    if (isBot(activity.membersRemoved)) removeTeam(db, teamId);
    else if (isBot(activity.membersAdded)) await addChannel(db, activity, activity.channelData.settings?.selectedChannel?.id || activity.channelData.channel?.id || teamId);
    else if (activity.channelData.eventType === 'channelDeleted' && activity.channelData.channel?.id) db.prepare('DELETE FROM platform_chat_channels WHERE bot_channel_id = ?').run(activity.channelData.channel.id);
  } else if (activity.type === 'message' && activity.conversation?.id) {
    const row = activity.conversation.conversationType === 'channel' ? await addChannel(db, activity, activity.channelData?.channel?.id) : null;
    const text = row ? 'This channel is now listed in AppCrane. A platform admin chooses what it gets under Settings, Mail & Teams.'
      : 'Mention me in a team channel to list that channel in AppCrane.';
    await reply(db, activity.serviceUrl, activity.conversation.id, text).catch((e) => log.warn(`[teams-bot] reply failed: ${e.message}`));
  }
  return {};
}
