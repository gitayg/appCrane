// Post to a channel the bot is in, and keep the cards with buttons true: one
// decided in the dashboard, by an agent or by its expiry changes in Teams too.

import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { decisionCard, goneCard } from './cards.js';
import { postCard, updateCard } from './connector.js';
import { botRow } from './config.js';

const KEEP_DAYS = 30;
const SWEEP_MS = 60_000;

/** subject: { kind, id } for a card with buttons, else `content` is posted as it is. */
export async function postToBotChannel(row, { subject = null, content }, db = getDb()) {
  const d = subject && decisionCard(subject.kind, subject.id, db);
  const sent = await postCard(db, row, d ? d.content : content);
  if (d?.open && sent.conversationId && sent.activityId) {
    db.prepare('INSERT INTO teams_cards (channel_id, conversation_id, activity_id, kind, ref_id, state) VALUES (?, ?, ?, ?, ?, ?)')
      .run(row.id, sent.conversationId, sent.activityId, subject.kind, subject.id, d.state);
  }
}

/** Bring every open card up to date, or only those of one subject. Returns how many changed. */
export async function refreshCards({ kind = null, id = null } = {}, db = getDb()) {
  if (!botRow(db)) return 0;
  db.prepare(`DELETE FROM teams_cards WHERE created_at < datetime('now', '-${KEEP_DAYS} days')`).run();
  const rows = db.prepare(`SELECT t.*, c.bot_service_url FROM teams_cards t JOIN platform_chat_channels c ON c.id = t.channel_id
    WHERE t.open = 1 AND (? IS NULL OR (t.kind = ? AND t.ref_id = ?)) ORDER BY t.id LIMIT 200`).all(kind, kind, id);
  let n = 0;
  for (const r of rows) {
    const d = decisionCard(r.kind, r.ref_id, db);
    if (d && d.state === r.state) continue;
    const save = (state, isOpen) => db.prepare('UPDATE teams_cards SET state = ?, open = ? WHERE id = ?').run(state, isOpen ? 1 : 0, r.id);
    try {
      await updateCard(db, r.bot_service_url, r.conversation_id, r.activity_id, d ? d.content : goneCard());
      save(d ? d.state : 'gone', !!d?.open);
      n++;
    } catch (e) {
      if (!e.retry) save('unreachable', false); // the message or the team is gone: do not try every minute
      log.warn(`[teams-bot] card #${r.id} not updated: ${e.message}`);
    }
  }
  return n;
}

let timer = null;
let busy = false;
export function startTeamsCardSweep() {
  if (timer) return;
  timer = setInterval(async () => {
    if (busy) return;
    busy = true;
    try { await refreshCards(); } catch (e) { log.warn(`[teams-bot] card sweep failed: ${e.message}`); } finally { busy = false; }
  }, SWEEP_MS);
  timer.unref?.();
}
