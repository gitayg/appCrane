// Patch status: what the dependency and image scans report now, which
// advisories are still open and since when, and what RCE auto-patch and
// runtime auto-patch did in the window.
//
// Severity: neither scanner stores one. A finding is { name, version,
// ecosystem, ids[], fixed } (scanShapes.assertFinding); the OSV severity is
// only read live when an alert mail is composed (vulnAlerts.describe). So this
// section counts findings, advisories and whether a fix exists, and says so,
// rather than inventing a severity.

import { fleetScanSummary } from '../appScan.js';
import { ageDays, isoOf, toSql } from './time.js';

const OLDEST = 10;
const RECENT_RUNS = 20;
export const RUN_STATUSES = Object.freeze(['applied', 'applied_sandbox', 'awaiting_approval', 'fallback', 'rolled_back', 'deferred', 'running', 'ineligible']);
export const SEVERITY_NOTE = 'Severity is not recorded: the scanners store the package, its advisories and the fixed version, not a severity.';

function scanState(db) {
  const rows = fleetScanSummary(db);
  const env = (name) => ({ env: name, apps_with_findings: 0, findings: 0, advisories: 0, fixable: 0, no_fix: 0, errors: 0, skipped: 0, apps: [] });
  const byEnv = { production: env('production'), sandbox: env('sandbox') };
  const scanned = new Set();
  const allApps = new Set();
  for (const r of rows) {
    allApps.add(r.app_id);
    if (!r.env || !byEnv[r.env]) continue;
    scanned.add(r.app_id);
    const e = byEnv[r.env];
    if (r.status === 'error') e.errors += 1;
    if (r.status === 'skipped') e.skipped += 1;
    if (r.status !== 'findings' || !r.findings.length) continue;
    e.apps_with_findings += 1;
    e.findings += r.findings.length;
    e.advisories += r.findings.reduce((s, f) => s + (Array.isArray(f.ids) ? f.ids.length : 0), 0);
    e.fixable += r.findings.filter((f) => f.fixed).length;
    e.no_fix += r.findings.filter((f) => !f.fixed).length;
    e.apps.push({ slug: r.slug, name: r.name, findings: r.findings.length, scanned_at: isoOf(r.scanned_at) });
  }
  for (const e of Object.values(byEnv)) e.apps.sort((a, b) => b.findings - a.findings || a.slug.localeCompare(b.slug));
  const never = [...allApps].filter((id) => !scanned.has(id));
  const neverApps = rows.filter((r) => never.includes(r.app_id)).map((r) => ({ slug: r.slug, name: r.name }));
  return { by_env: [byEnv.production, byEnv.sandbox], never_scanned: neverApps.length, never_scanned_apps: neverApps };
}

function openAdvisories(db, nowMs) {
  const total = db.prepare('SELECT COUNT(*) AS n, COUNT(DISTINCT app_id) AS apps FROM vuln_alerts').get();
  const oldest = db.prepare(`
    SELECT v.advisory_id, v.ecosystem, v.package, v.alerted_at, a.slug, a.name
      FROM vuln_alerts v JOIN apps a ON a.id = v.app_id
     ORDER BY v.alerted_at ASC, v.id ASC LIMIT ?`).all(OLDEST);
  return {
    count: total.n,
    apps: total.apps,
    oldest: oldest.map((r) => ({
      app: { slug: r.slug, name: r.name }, advisory: r.advisory_id, package: r.package, ecosystem: r.ecosystem,
      first_seen: isoOf(r.alerted_at), age_days: ageDays(r.alerted_at, nowMs),
    })),
  };
}

function runs(db, since, until) {
  const counts = Object.fromEntries(RUN_STATUSES.map((s) => [s, { dependency: 0, runtime: 0, total: 0 }]));
  for (const [table, kind] of [['auto_patch_runs', 'dependency'], ['runtime_patch_runs', 'runtime']]) {
    for (const r of db.prepare(`SELECT status, COUNT(*) AS n FROM ${table} WHERE started_at >= ? AND started_at <= ? GROUP BY status`).all(since, until)) {
      if (!counts[r.status]) continue;
      counts[r.status][kind] += r.n;
      counts[r.status].total += r.n;
    }
  }
  const recent = db.prepare(`
    SELECT * FROM (
      SELECT 'dependency' AS kind, p.id, p.status, p.package AS subject, p.advisory_id AS advisory, p.from_version, p.to_version,
             p.reason, p.started_at, p.finished_at, a.slug, a.name
        FROM auto_patch_runs p JOIN apps a ON a.id = p.app_id
       WHERE p.started_at >= ? AND p.started_at <= ? AND p.status IN ('applied', 'applied_sandbox', 'awaiting_approval', 'fallback', 'rolled_back')
      UNION ALL
      SELECT 'runtime', r.id, r.status, r.runtime, r.advisory_key, r.from_version, r.to_version,
             r.reason, r.started_at, r.finished_at, a.slug, a.name
        FROM runtime_patch_runs r JOIN apps a ON a.id = r.app_id
       WHERE r.started_at >= ? AND r.started_at <= ? AND r.status IN ('applied', 'applied_sandbox', 'awaiting_approval', 'fallback', 'rolled_back')
    ) ORDER BY started_at DESC, id DESC LIMIT ?`).all(since, until, since, until, RECENT_RUNS);
  return {
    counts,
    recent: recent.map((r) => ({
      kind: r.kind, id: r.id, status: r.status, app: { slug: r.slug, name: r.name }, subject: r.subject, advisory: r.advisory,
      from_version: r.from_version, to_version: r.to_version, reason: r.reason,
      started_at: isoOf(r.started_at), finished_at: isoOf(r.finished_at),
      link: `/app?slug=${encodeURIComponent(r.slug)}&tab=security`,
    })),
  };
}

export function patchSection(db, { nowMs, sinceMs }) {
  return {
    severity: null,
    severity_note: SEVERITY_NOTE,
    scans: scanState(db),
    open_advisories: openAdvisories(db, nowMs),
    runs: runs(db, toSql(sinceMs), toSql(nowMs)),
  };
}
