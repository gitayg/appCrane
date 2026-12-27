// The identity an app passes on when its server calls AppCrane for one of its
// users: the X-AppCrane-* headers AppCrane signed for the app on that user's
// request, copied onto the call. Checked with the app's own per-environment
// identity secret and appcrane-tenant's verifyIdentity (five-minute freshness).
// Used by the connections gateway (forward_identity) and the LLM gateway (usage
// attribution).

import { identitySecretFor } from './identitySignature.js';
import { realActorId } from './sandboxViewAs.js';
import { orgFromEmail, verifyIdentity } from '../../packages/tenant/index.js';

export const IDENTITY_SIG_HEADERS = ['X-AppCrane-Identity-Sig', 'X-AppCrane-Identity-Sig-V2', 'X-AppCrane-Identity-Sig-V3'];

/**
 * null when none of `triggerHeaders` is present (no identity passed on).
 * false when one is, but no secret of this app in `envs` verifies a fresh
 * signature carrying a user id. Otherwise the verified identity plus the env
 * whose secret signed it.
 */
export function verifyPassedIdentity(db, appId, headers, { envs, triggerHeaders = IDENTITY_SIG_HEADERS }) {
  if (!triggerHeaders.some((h) => headers[h.toLowerCase()])) return null;
  for (const env of envs) {
    try {
      const who = verifyIdentity({ headers }, { secret: identitySecretFor(db, appId, env) });
      if (who.userId) {
        // A sandbox opened as another person: the call is the real person's.
        const id = realActorId(who);
        if (String(id) === who.userId) return { ...who, env };
        const real = db.prepare('SELECT id, email FROM users WHERE id = ? AND active = 1').get(id);
        return real ? { ...who, userId: String(real.id), email: real.email || '', org: orgFromEmail(real.email || ''), env } : false;
      }
    } catch (_) { /* try the next environment's secret */ }
  }
  return false;
}
