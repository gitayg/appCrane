// The card for something a person can decide: a production release or a request
// for access. It is built from the row as it is now, so the same function writes
// the first post, the answer to a click and the later "approved by" edit.
//
// Everyone in the channel reads it. It names the app, the version and people,
// and never a note, a deploy error or a request's own words.

import { getDb } from '../../db.js';
import { dashboardBaseUrl } from '../vulnRequests.js';
import { serverName } from '../mailServerName.js';
import { appLabel, plain } from '../platformChat.js';
import { expireIfDue, viewRequest } from '../productionApproval.js';
import { accessRequestView } from '../accessDecision.js';
import { botRow } from './config.js';

export const decideUrl = (kind, slug, id) => `${dashboardBaseUrl()}/decide?app=${encodeURIComponent(slug)}&${kind}=${id}`;

const text = (t, more = {}) => ({ type: 'TextBlock', text: plain(t), wrap: true, ...more });
const frame = (title, lines, actions = []) => ({
  $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4',
  body: [text(title, { weight: 'Bolder', size: 'Medium' }), ...lines.filter(Boolean).map((l) => text(l, { spacing: 'Small' })), text(`AppCrane at ${serverName()}`, { isSubtle: true, size: 'Small' })],
  ...(actions.length && { actions }),
});
const act = (title, kind, id, decision, more = {}) => ({ type: 'Action.Execute', title, verb: 'appcrane-decide', data: { kind, id, decision }, ...more });
const open = (title, url) => ({ type: 'Action.OpenUrl', title, url });
/** A second tap before anything is refused, with room for a reason. */
const refuse = (title, kind, id, decision) => ({
  type: 'Action.ShowCard', title,
  card: { type: 'AdaptiveCard', version: '1.4', body: [{ type: 'Input.Text', id: 'note', label: 'Reason (optional)', maxLength: 500, isMultiline: true }], actions: [act(title, kind, id, decision, { style: 'destructive' })] },
});

const release = (db, id, direct) => {
  const read = () => db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(id);
  if (read()?.status === 'pending') expireIfDue(db, read());
  const row = read();
  const app = row && db.prepare('SELECT * FROM apps WHERE id = ?').get(row.app_id);
  if (!app) return null;
  const v = viewRequest(db, row);
  const url = decideUrl('release', app.slug, id);
  const what = `${v.version ? `Version ${v.version}` : `Sandbox deployment #${v.sandbox_deployment_id}`}, asked for by ${v.requested_by?.name || 'AppCrane'}.`;
  const side = (s, label) => (s.approved ? `${label}: approved by ${s.by?.name || 'someone'}` : `${label}: waiting`);
  const lines = [what, side(v.owner, 'App owner'), side(v.admin, 'Platform admin')];
  const base = { app, open: false, state: `${v.status}:${v.owner.approved ? 'o' : ''}${v.admin.approved ? 'a' : ''}` };
  const by = v.decided_by?.name ? ` by ${v.decided_by.name}` : '';
  if (v.status === 'pending') {
    return { ...base, open: true, state: `${base.state}:${direct ? 'd' : ''}`, content: frame(`${appLabel(app)}: production release waiting for approval`, lines, [
      direct ? act('Approve', 'release', id, 'approve', { style: 'positive' }) : open('Review and approve', url),
      refuse('Reject', 'release', id, 'reject'), ...(direct ? [open('Details', url)] : []),
    ]) };
  }
  const title = {
    promoting: `${appLabel(app)}: approved, going to production`, promoted: `${appLabel(app)}: approved and sent to production`,
    rejected: `${appLabel(app)}: production release rejected${by}`, cancelled: `${appLabel(app)}: production release request cancelled`,
    superseded: `${appLabel(app)}: replaced by a newer release request`, expired: `${appLabel(app)}: release request expired`,
    failed: `${appLabel(app)}: the approved release did not go to production`,
  }[v.status] || `${appLabel(app)}: release request ${v.status}`;
  return { ...base, open: v.status === 'promoting', content: frame(title, lines, [open('Open in AppCrane', url)]) };
};

const access = (db, id) => {
  const row = db.prepare('SELECT * FROM enhancement_requests WHERE id = ?').get(id);
  const app = row && db.prepare('SELECT * FROM apps WHERE slug = ?').get(row.app_slug);
  if (!app) return null;
  const v = accessRequestView(db, app, row);
  const who = v.requested_by.name || 'Someone';
  const url = decideUrl('access', app.slug, id);
  if (v.status === 'open') {
    return { app, open: true, state: 'open', content: frame(`${who} asked for access to ${appLabel(app)}`, ["The app's owner or a platform admin can answer."], [
      act('Approve', 'access', id, 'approve', { style: 'positive' }), refuse('Deny', 'access', id, 'deny'), open('Details', url),
    ]) };
  }
  return { app, open: false, state: v.status, content: frame(v.status === 'approved' ? `${who} now has access to ${appLabel(app)}` : `${who}'s request for access to ${appLabel(app)} was closed`, [], [open('Open in AppCrane', url)]) };
};

/** { app, content, state, open } for a subject as it is now, or null when it is gone. */
export function decisionCard(kind, id, db = getDb()) {
  if (kind === 'release') return release(db, id, botRow(db)?.direct_release === 1);
  if (kind === 'access') return access(db, id);
  return null;
}

export const goneCard = () => frame('This request no longer exists', []);
