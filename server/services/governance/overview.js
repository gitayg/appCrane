// The governance overview: one read-only picture for a platform admin (or the
// CISO they show it to) of apps by risk class, open approvals, patch status,
// production changes, audit integrity and ownership. Each section reads the
// service that owns its data; see the section files for what is counted.

import { ownershipSummary } from '../ownership/report.js';
import { riskSection } from './risk.js';
import { approvalsSection } from './approvals.js';
import { patchSection } from './patch.js';
import { changesSection } from './changes.js';
import { integritySection } from './integrity.js';
import { DAY_MS, WINDOW_DAYS } from './time.js';

export function governanceOverview(db, { now = new Date() } = {}) {
  const nowMs = now.getTime();
  const sinceMs = nowMs - WINDOW_DAYS * DAY_MS;
  const window = { days: WINDOW_DAYS, from: new Date(sinceMs).toISOString(), to: now.toISOString() };
  const ownership = ownershipSummary(db, { now });
  return {
    generated_at: now.toISOString(),
    window,
    risk: riskSection(db),
    approvals: approvalsSection(db, { nowMs }),
    patch: patchSection(db, { nowMs, sinceMs }),
    production_changes: changesSection(db, { nowMs, sinceMs }),
    audit_integrity: integritySection(db, { nowMs }),
    ownership: { ...ownership, link: '/ownership' },
  };
}

/** The production-change section alone, for the CSV export. */
export function productionChanges(db, { now = new Date() } = {}) {
  const nowMs = now.getTime();
  return { generated_at: now.toISOString(), ...changesSection(db, { nowMs, sinceMs: nowMs - WINDOW_DAYS * DAY_MS }) };
}
