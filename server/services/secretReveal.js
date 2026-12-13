// One record for every plaintext read of an app's secrets, whichever door it
// came through (the env route's env-reveal, the MCP tool's secret-reveal):
// one throttle, one audit row, one owner notice.
import { getDb } from '../db.js';
import { logAudit } from '../middleware/audit.js';
import log from '../utils/logger.js';
import { AppError } from '../utils/errors.js';
import { notifySecretReveal } from './emailService.js';

// ── Plaintext-reveal throttle (v2.44.0) ──────────────────────────────────────
//
// Both numbers are set against the ACTUAL client, not a guess. The admin SPA
// (studio-web AppManager) loaded the Environment tab with ?reveal=true and called
// load() again after every set and every delete (it now loads the masked list and
// reveals one key at a time through POST .../:key/reveal), so one honest sitting — open
// the tab, add half a dozen variables, delete a stale one, switch between the
// sandbox and production tabs — is on the order of 15-20 reveals in a few
// minutes. 30 per 10 minutes clears that with room to spare, which is the point:
// a throttle that fires during real incident response is a throttle an operator
// will demand be removed, and then there is none.
//
// Above that line there is no human workflow left. 30 full-environment dumps in
// 10 minutes is a script, and the caller gets 429 rather than the plaintext.
//
// Budget is counted per (user, app) across BOTH envs and across BOTH doors —
// this route's `env-reveal` and the MCP tool's `secret-reveal` — so a caller
// cannot get a fresh allowance by switching from HTTP to MCP or from sandbox to
// production. It is read from the audit log rather than process memory so a
// restart does not hand an attacker a clean budget.
const REVEAL_WINDOW_MIN = 10;
const REVEAL_MAX_PER_WINDOW = 30;

// Coalescing window for the owner notification. Same reasoning inverted: with
// the SPA re-revealing after every mutation, mailing on each event would put ~15
// identical notices in an owner's inbox for one editing session, and the third
// one teaches them to filter the rest. One notice per person per app per 30
// minutes keeps the signal; the audit log keeps the complete record.
const REVEAL_NOTICE_COOLDOWN_MIN = 30;

// Throttle, audit and notify for a plaintext read of `keys`. Throws 429 (and
// records nothing) once the caller's reveal budget for this app is spent.
// Keys only — the values are the thing being protected.
export function recordSecretReveal({ user, app, env, keys, action }) {
  const db = getDb();
  // Both counts are taken BEFORE this reveal is logged, so "recent" and
  // "notified" mean strictly prior events and the arithmetic is unambiguous.
  const countReveals = (minutes) => db.prepare(`
    SELECT COUNT(*) AS n FROM audit_log
    WHERE user_id = ? AND app_id = ? AND action IN ('env-reveal', 'secret-reveal', 'env_file.reveal')
      AND created_at >= datetime('now', ?)
  `).get(user.id, app.id, `-${minutes} minutes`).n;

  if (countReveals(REVEAL_WINDOW_MIN) >= REVEAL_MAX_PER_WINDOW) {
    // Logged at error: hitting this ceiling is never routine use.
    log.error(`SECRET REVEAL THROTTLED ${app.slug}/${env} — user ${user.id} exceeded ${REVEAL_MAX_PER_WINDOW} reveals in ${REVEAL_WINDOW_MIN}m`);
    throw new AppError(
      `Too many secret reveals for this app (${REVEAL_MAX_PER_WINDOW} per ${REVEAL_WINDOW_MIN} minutes). Wait and retry, or ask a platform admin.`,
      429, 'REVEAL_THROTTLED'
    );
  }

  const alreadyNotified = countReveals(REVEAL_NOTICE_COOLDOWN_MIN) > 0;

  logAudit(user.id, app.id, action, action === 'secret-reveal' ? { env, key: keys[0] } : { env, keys });
  log.warn(`SECRET REVEAL ${app.slug}/${env} (${keys.length} key(s)) by user ${user.id}`);

  if (!alreadyNotified) {
    // Fire-and-forget: the reveal must not block on SMTP, and a mail
    // transport that is down must not turn a valid read into a 500.
    notifySecretReveal(app, env, user, keys)
      .catch(e => log.error(`Secret-reveal notification failed for ${app.slug}/${env}: ${e.message}`));
  }
}
