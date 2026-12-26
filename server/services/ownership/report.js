// The ownership report: every app with its owners, their last activity, the
// app's last production deploy and its state (state.js). Platform admins only
// (routes/ownershipReport.js). Owners carry what GET /api/users already shows
// a platform admin: id, name, e-mail, kind and last sign-in.

import { ownerActivity, jdToMs, msToIso } from './activity.js';
import { classify, dormantAfterDays } from './state.js';
import { notPreview } from '../previews/store.js';

function lastProductionDeploys(db) {
  const rows = db.prepare(`
    SELECT d.app_id, d.id, d.version, d.status, julianday(COALESCE(d.finished_at, d.started_at)) AS at_jd
      FROM deployments d
     WHERE d.env = 'production' AND d.status IN ('live', 'rolled_back')
       AND d.id = (SELECT d2.id FROM deployments d2
                    WHERE d2.app_id = d.app_id AND d2.env = 'production' AND d2.status IN ('live', 'rolled_back')
                    ORDER BY d2.started_at DESC, d2.id DESC LIMIT 1)`).all();
  return new Map(rows.map((r) => [r.app_id, { id: r.id, version: r.version, status: r.status, at: msToIso(jdToMs(r.at_jd)) }]));
}

function openDormancies(db) {
  const rows = db.prepare('SELECT app_id, julianday(dormant_since) AS jd, notified_at FROM app_owner_dormancy WHERE resolved_at IS NULL').all();
  return new Map(rows.map((r) => [r.app_id, { dormant_since: msToIso(jdToMs(r.jd)), notified: r.notified_at != null }]));
}

/** Every app classified at `now`, without the deploy and dormancy-row joins the report adds. */
export function classifyApps(db, { now = new Date(), days = dormantAfterDays(db) } = {}) {
  const nowMs = now.getTime();
  const owners = ownerActivity(db);
  const apps = db.prepare(`SELECT id, slug, name, julianday(created_at) AS created_jd FROM apps WHERE ${notPreview()} ORDER BY slug`).all();
  return apps.map((a) => {
    const all = owners.get(a.id) || [];
    const active = all.filter((o) => o.active);
    return { app: a, owners: all, active, ...classify({ activeOwners: active, appCreatedMs: jdToMs(a.created_jd), nowMs, days }) };
  });
}

export function ownershipReport(db, { now = new Date() } = {}) {
  const days = dormantAfterDays(db);
  const deploys = lastProductionDeploys(db);
  const dormancy = openDormancies(db);
  const apps = classifyApps(db, { now, days }).map((c) => ({
    id: c.app.id,
    slug: c.app.slug,
    name: c.app.name,
    state: c.state,
    active_owner_count: c.active.length,
    single_owner: c.active.length === 1,
    last_owner_activity_at: msToIso(c.last_activity_ms),
    idle_since: msToIso(c.idle_since_ms),
    dormant_since: c.state === 'dormant' ? dormancy.get(c.app.id)?.dormant_since ?? null : null,
    last_production_deploy: deploys.get(c.app.id) || null,
    owners: c.owners.map((o) => ({
      id: o.id, name: o.name, email: o.email, kind: o.kind, active: o.active,
      last_activity_at: msToIso(o.last_activity_ms), last_activity_source: o.last_activity_source,
      last_sign_in_at: msToIso(o.sign_in_ms),
    })),
  }));
  return { generated_at: now.toISOString(), dormant_after_days: days, summary: summarize(apps), apps };
}

function summarize(apps) {
  const out = { apps: apps.length, owned: 0, dormant: 0, orphaned: 0, single_owner: 0 };
  for (const a of apps) {
    out[a.state]++;
    if (a.single_owner) out.single_owner++;
  }
  return out;
}

export function ownershipSummary(db, { now = new Date() } = {}) {
  return summarize(classifyApps(db, { now }).map((c) => ({ state: c.state, single_owner: c.active.length === 1 })));
}
