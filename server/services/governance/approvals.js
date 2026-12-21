// Open approvals: everything waiting on a person's decision, oldest first,
// each with its age and the page where it is decided. Counts are exact
// (COUNT(*)); the item lists are bounded.

import { OPEN_STATUSES, viewRequest } from '../productionApproval.js';
import { publicRow } from '../capabilities/store.js';
import { getCampaign } from '../accessReviews/campaigns.js';
import { campaignPath } from '../accessReviews/notify.js';
import { listIntake, pendingIntakeCount } from '../appIntake.js';
import { ageDays, fromSql, isoOf } from './time.js';

const ITEMS = 10;
const appLink = (slug, tab = 'overview') => `/app?slug=${encodeURIComponent(slug)}&tab=${tab}`;

const COUNTS = {
  promotions: (db) => db.prepare(`SELECT COUNT(*) AS n FROM promotion_requests WHERE status IN (${OPEN_STATUSES.map(() => '?').join(',')})`).get(...OPEN_STATUSES).n,
  capabilities: (db) => db.prepare("SELECT COUNT(*) AS n FROM capability_requests WHERE status = 'pending'").get().n,
  access_reviews: (db) => db.prepare("SELECT COUNT(*) AS n FROM access_review_campaigns WHERE status = 'open'").get().n,
  owner_transfers: (db) => db.prepare("SELECT COUNT(*) AS n FROM app_owner_transfers WHERE status = 'pending'").get().n,
  intake: pendingIntakeCount,
};

/** The Open approvals total alone, without building the item lists. */
export const openApprovalsCount = (db) => Object.values(COUNTS).reduce((s, f) => s + f(db), 0);

function promotions(db, nowMs) {
  const marks = OPEN_STATUSES.map(() => '?').join(',');
  const count = COUNTS.promotions(db);
  const rows = db.prepare(`
    SELECT r.*, a.slug, a.name FROM promotion_requests r JOIN apps a ON a.id = r.app_id
     WHERE r.status IN (${marks}) ORDER BY r.created_at ASC, r.id ASC LIMIT ?`).all(...OPEN_STATUSES, ITEMS);
  const items = rows.map((r) => {
    const v = viewRequest(db, r);
    const waiting = [!v.owner.approved && 'app owner', !v.admin.approved && 'platform admin'].filter(Boolean);
    return {
      id: r.id, app: { slug: r.slug, name: r.name },
      title: `Promote ${v.version ? `v${v.version}` : `sandbox release #${r.sandbox_deployment_id}`} to production`,
      detail: r.status === 'promoting' ? 'Approved, promotion running' : `Waiting for ${waiting.join(' and ') || 'nobody'}`,
      requested_by: v.requested_by?.name ?? (r.requested_by == null ? 'AppCrane' : null),
      created_at: isoOf(r.created_at), age_days: ageDays(r.created_at, nowMs),
      overdue: fromSql(r.expires_at) != null && fromSql(r.expires_at) < nowMs,
      link: appLink(r.slug),
    };
  });
  return { key: 'promotions', label: 'Production promotions', count, items, link: null };
}

function capabilities(db, nowMs) {
  const count = COUNTS.capabilities(db);
  const rows = db.prepare("SELECT * FROM capability_requests WHERE status = 'pending' ORDER BY created_at ASC, id ASC LIMIT ?").all(ITEMS);
  const items = rows.map((r) => {
    const v = publicRow(db, r);
    return {
      id: r.id, app: v.app, title: `Capability: ${v.label}`, detail: v.reason || null,
      requested_by: v.requested_by?.name ?? null,
      created_at: isoOf(r.created_at), age_days: ageDays(r.created_at, nowMs), overdue: false,
      link: '/capability-approvals',
    };
  });
  return { key: 'capabilities', label: 'Capability requests', count, items, link: '/capability-approvals' };
}

function accessReviews(db, nowMs) {
  const rows = db.prepare("SELECT id FROM access_review_campaigns WHERE status = 'open' ORDER BY due_at ASC, id ASC").all();
  const campaigns = rows.map((r) => getCampaign(db, r.id));
  const overdue = campaigns.filter((c) => fromSql(c.due_at) < nowMs).length;
  const items = campaigns.slice(0, ITEMS).map((c) => ({
    id: c.id, app: null, title: `Access review: ${c.name}`,
    detail: `${c.reviews_completed} of ${c.reviews} reviews done, ${c.decided} of ${c.items} people decided${c.agent_items ? `, ${c.agent_decided} of ${c.agent_items} agent credentials` : ''}`,
    requested_by: null, created_at: isoOf(c.started_at), age_days: ageDays(c.started_at, nowMs),
    due_at: isoOf(c.due_at), overdue: fromSql(c.due_at) < nowMs,
    link: campaignPath(c.id),
  }));
  return { key: 'access_reviews', label: 'Access review campaigns', count: campaigns.length, overdue, items, link: '/access-reviews/campaigns' };
}

function ownerTransfers(db, nowMs) {
  const count = COUNTS.owner_transfers(db);
  const rows = db.prepare(`
    SELECT t.id, t.kind, t.created_at, t.expires_at, a.slug, a.name, u.name AS nominee
      FROM app_owner_transfers t JOIN apps a ON a.id = t.app_id LEFT JOIN users u ON u.id = t.nominee_user_id
     WHERE t.status = 'pending' ORDER BY t.created_at ASC, t.id ASC LIMIT ?`).all(ITEMS);
  const items = rows.map((r) => ({
    id: r.id, app: { slug: r.slug, name: r.name },
    title: r.kind === 'orphan' ? 'New owner for an app without one' : 'Ownership handover',
    detail: r.nominee ? `Waiting for ${r.nominee} to accept` : null, requested_by: null,
    created_at: isoOf(r.created_at), age_days: ageDays(r.created_at, nowMs),
    overdue: fromSql(r.expires_at) != null && fromSql(r.expires_at) < nowMs,
    link: '/owner-transfers',
  }));
  return { key: 'owner_transfers', label: 'Owner transfers', count, items, link: '/owner-transfers' };
}

function intake(db, nowMs) {
  // listIntake is the approver queue (newest first, at most 500): the count is
  // taken on its own so it stays exact past that.
  const count = COUNTS.intake(db);
  const pending = listIntake(db, { status: 'pending' });
  const items = [...pending].reverse().slice(0, ITEMS).map((r) => ({
    id: r.app_id, app: { slug: r.slug, name: r.name }, title: 'App intake review',
    detail: `Classified ${r.data_classification}${r.personal_data ? ', personal data' : ''}`,
    requested_by: r.submitted_by_name || null,
    created_at: isoOf(r.submitted_at), age_days: ageDays(r.submitted_at, nowMs), overdue: false,
    link: '/intake',
  }));
  return { key: 'intake', label: 'App intake reviews', count, items, link: '/intake' };
}

export function approvalsSection(db, { nowMs }) {
  const kinds = [promotions(db, nowMs), capabilities(db, nowMs), accessReviews(db, nowMs), ownerTransfers(db, nowMs), intake(db, nowMs)];
  const ages = kinds.flatMap((k) => k.items.map((i) => i.age_days)).filter((a) => a != null);
  return {
    total: kinds.reduce((s, k) => s + k.count, 0),
    oldest_age_days: ages.length ? Math.max(...ages) : null,
    kinds,
  };
}
