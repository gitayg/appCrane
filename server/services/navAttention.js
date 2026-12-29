// Sidebar badges: per nav item, how many things wait for the caller to act on,
// each counted the way that item's page lists them. Platform-admin pages are
// counted only for platform admins.

import { isPlatformAdmin } from '../utils/roles.js';
import { pendingReviewCountForUser } from './accessReviews/queries.js';
import { overdueCampaignCount } from './accessReviews/campaigns.js';
import { countRequests } from './capabilities/store.js';
import { pendingBlockCount } from './buildingBlocks.js';
import { pendingIntakeCount } from './appIntake.js';
import { openApprovalsCount } from './governance/approvals.js';
import { ownershipSummary } from './ownership/report.js';
import { openFindingsCount } from './reconcileState.js';
import { collectNeedsAttention } from './needsAttention.js';

export function navAttentionCounts(db, user) {
  const counts = { 'access-reviews': pendingReviewCountForUser(db, user) };
  if (!isPlatformAdmin(user)) return counts;
  const own = ownershipSummary(db);
  const attention = collectNeedsAttention(db).counts;
  return {
    ...counts,
    governance: openApprovalsCount(db),
    ownership: own.orphaned + own.dormant,
    intake: pendingIntakeCount(db),
    'capability-approvals': countRequests(db, { status: 'pending' }) + countRequests(db, { status: 'unreviewed' }) + pendingBlockCount(db),
    'access-review-campaigns': overdueCampaignCount(db),
    reconcile: openFindingsCount(db),
    'needs-attention': attention.critical + attention.warning,
  };
}
