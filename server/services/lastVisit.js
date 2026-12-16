import { activityOf } from './envActivity.js';
import { sleepBlockers } from './sleepPolicy.js';

// The last visit to an app environment: when, and by whom. A visit is a
// request through the app's URL (envActivity.js noteRequest at forward_auth).
// An env with a sleep blocker has requests AppCrane does not see, so its last
// visit is "unknown", never a date that could read as silence.
//
// showVisitor: false leaves last_visitor null and says why in
// last_visitor_hidden ('role' or 'aggregates_only'); the caller decides who may
// see a visitor's name, as the usage routes do.

export function lastVisitOf(db, app, env, { showVisitor = true, hiddenWhy = 'role' } = {}) {
  const blockers = sleepBlockers(db, app, env);
  const act = activityOf(db, app.id, env);
  const at = act.lastRequestAt ? new Date(act.lastRequestAt).toISOString() : null;
  let visitor = null;
  if (showVisitor && act.lastUserId != null) {
    const u = db.prepare('SELECT id, name, email FROM users WHERE id = ?').get(act.lastUserId);
    visitor = u ? { id: u.id, name: u.name || null, email: u.email || null } : { id: act.lastUserId, name: null, email: null };
  }
  return {
    visits_unknown: blockers.length > 0,
    last_visit_at: at,
    last_visitor: visitor,
    last_visitor_signed_in: at && showVisitor ? act.lastUserId != null : null,
    last_visitor_hidden: showVisitor ? null : hiddenWhy,
  };
}
