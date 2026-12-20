import { has, requirePro, LICENCE_REQUEST_URL, REQUIRED_MESSAGES } from '../pro/index.js';
import log from '../utils/logger.js';
import { normalizeFrameAncestors } from '../utils/frameAncestors.js';

// Embedding is the third feature a licence unlocks (v2.190.0, the owner's
// decision of 2026-12-20), after backups and outside sign-in. It covers three
// things, and nothing else:
//
//   1. Apps inside other sites: an app's own "Allowed embedders"
//      (apps.frame_ancestors). Without a valid licence (trial and the 14-day
//      grace count as valid) every reader treats it as empty, so the app gets
//      AppCrane's default framing policy: the platform's same-site default
//      (utils/embed.js platformEmbedAncestors, Settings > Security) or the
//      upstream's own headers. Readers: caddy.js (the /<slug> routes and the
//      per-app hosts), sleepWakeHandler.frameLikeApp (/api/_crashed) and
//      utils/embed.js frameAncestorsForRedirect. One exception keeps the app's
//      word: a value holding the 'none' opt-out (which only ever NARROWS the
//      default, see mergeAncestors) reads as "'none'", so an app its admin
//      locked down is never opened up to the same-site default because the
//      licence lapsed.
//   2. The Launcher API: GET /api/launcher (routes/launcher.js) answers 402
//      PRO_REQUIRED to any caller that passed requireAuth (a bad or missing
//      token is still 401 first). AppCrane's own /launch page does not use it
//      and stays free.
//   3. Sign-in inside a frame: /login, /launch, /applications and
//      /api/identity/verify's sign-in 302 keep the global X-Frame-Options:
//      SAMEORIGIN instead of relaxing it for an app's embedders
//      (frameAncestorsForRedirect returns null). Full-page sign-in, and the
//      dashboard's own app frames (same origin, or the isolated hosts' handoff),
//      keep working.
//
// Setting a new non-empty "Allowed embedders" (PUT /api/apps/:slug,
// appcrane_update_app) answers 402 PRO_REQUIRED; clearing it, setting a bare
// 'none', or sending the value already stored, does not. Saved values are
// never deleted: they apply again once a licence is added. Because (1) lives
// in the Caddyfile, Caddy is re-applied when the licence is saved or removed
// (routes/pro.js) and whenever the licensed state changes by time alone
// (expiry, end of grace): see startEmbeddingLicenceWatch.

export const EMBEDDING_LICENCE_NOTICE = REQUIRED_MESSAGES.embedding;
export const LICENCE_PAGE_PATH = '/settings#security';
export const WATCH_INTERVAL_MS = 5 * 60 * 1000;

/** Whether embedding may run now. */
export function embeddingLicensed() {
  return has('embedding');
}

/** The block payloads that show or change embedding settings carry. */
export function embeddingLicence() {
  const licensed = embeddingLicensed();
  return { licensed, notice: licensed ? null : EMBEDDING_LICENCE_NOTICE, contact_url: LICENCE_REQUEST_URL, licence_page: LICENCE_PAGE_PATH };
}

/** Throws 402 PRO_REQUIRED without a valid licence. */
export function assertEmbeddingLicensed() {
  requirePro('embedding');
}

const hasNone = (v) => String(v || '').trim().split(/\s+/).some((t) => t.toLowerCase() === "'none'");

/**
 * The app's frame_ancestors as the framing policy should read it now: the
 * stored value while licensed. Without a licence a lapse must never make the
 * app MORE frameable than it was:
 * - no stored value: null (the default policy, unchanged);
 * - a value with the 'none' opt-out: "'none'";
 * - any other value with a platform default in force: null, so the app gets
 *   that default (mergeAncestors unions a list with the default, so the
 *   default alone is never wider than what applied while licensed);
 * - any other value with NO platform default: "'self'". Here the app's list
 *   was the only framing limit, and null would emit no override at all,
 *   leaving the app frameable by any site that its own headers allow.
 */
export function effectiveFrameAncestors(value, licensed = embeddingLicensed(), platformDefault = null) {
  if (licensed) return value ?? null;
  if (!value) return null;
  if (hasNone(value)) return "'none'";
  return platformDefault ? null : "'self'";
}

/**
 * Whether a write of `next` (already normalised, null to clear) over `current`
 * opens embedding and so needs a licence. Clearing never does, nor does a
 * bare 'none' (embeddable nowhere: it only narrows), nor re-sending the stored
 * value (a form that echoes every field).
 */
export function frameAncestorsWriteNeedsLicence(next, current) {
  if (next === null || next === undefined || next === '') return false;
  if (String(next).trim().toLowerCase() === "'none'") return false;
  // Compare like with like: `next` is normalised, the stored value may predate
  // normalisation (extra spaces, a different writer), so normalise it too.
  let stored = current ?? '';
  try { stored = normalizeFrameAncestors(current) ?? ''; } catch (_) { /* keep raw */ }
  return String(next) !== String(stored);
}

async function reloadNow(label) {
  try {
    const { reloadCaddy } = await import('./caddy.js');
    const r = await reloadCaddy();
    if (r && r.success === false) { log.warn(`[embedding] Caddy reload after ${label} failed: ${r.error}`); return false; }
    return true;
  } catch (e) {
    log.warn(`[embedding] Caddy reload after ${label}: ${e.message}`);
    return false;
  }
}

/**
 * After a licence is saved or removed: re-apply Caddy once the response has
 * gone out (reloading first can cut the connection the answer travels back
 * through, see routes/apps.js reloadCaddyAfterResponse). Always reloads: an
 * unchanged Caddyfile is a no-op in caddyApply.
 */
export function reloadCaddyForLicenceChange(res, label, reload = reloadNow) {
  const state = embeddingLicensed();
  // As in the watcher: the state counts as applied only once Caddy took it, so
  // a failed reload here is retried by the next watcher tick.
  res.once('finish', async () => { if ((await reload(label)) !== false) lastLicensed = state; });
}

let lastLicensed = null;
let timer = null;

/**
 * One watcher tick: re-applies Caddy when the licensed state differs from the
 * last one seen. A licence can lapse by time alone (expires_at passes, the
 * 14-day grace ends, a 31-day trial ends) with no request to react to.
 */
export async function checkEmbeddingLicence({ reload = reloadNow } = {}) {
  const now = embeddingLicensed();
  if (lastLicensed === null) { lastLicensed = now; return false; }
  if (now === lastLicensed) return false;
  log.info(`[embedding] licence ${now ? 'now valid' : 'no longer valid'}: re-applying Caddy so framing headers follow it`);
  // Remember the new state only once Caddy took it: a failed reload is tried
  // again on the next tick instead of leaving the old framing headers in place.
  if ((await reload('licence change')) === false) return false;
  lastLicensed = now;
  return true;
}

/**
 * Boot: remember the state the boot-time Caddy reload used, then check every
 * WATCH_INTERVAL_MS (5 min), so framing headers follow an expiry within
 * minutes. Never fatal.
 */
export function startEmbeddingLicenceWatch() {
  lastLicensed = embeddingLicensed();
  if (timer) return;
  timer = setInterval(() => { checkEmbeddingLicence().catch(() => {}); }, WATCH_INTERVAL_MS);
  timer.unref?.();
}

/** Tests only: forget the last state seen. */
export function _resetEmbeddingWatchForTests() {
  lastLicensed = null;
  if (timer) { clearInterval(timer); timer = null; }
}
