// The audit integrity badge: the last hash-chain verification as
// auditChain.chainStatus reports it. 'verified' only when the last run found
// no problem; a chain never verified is said to be so, not shown as fine.

import { chainStatus } from '../auditChain.js';
import { ageDays, isoOf } from './time.js';

export function integritySection(db, { nowMs }) {
  const s = chainStatus(db);
  const v = s.last_verification;
  const problems = v ? (v.total ?? v.total_problems ?? (Array.isArray(v.problems) ? v.problems.length : 0)) : 0;
  return {
    status: !v ? 'not_verified' : v.ok ? 'verified' : 'problems',
    last_verified_at: v ? isoOf(v.ran_at) : null,
    last_verified_age_days: v ? ageDays(v.ran_at, nowMs) : null,
    checked: v ? v.checked : 0,
    problems: v && !v.ok ? problems : 0,
    unsealed: s.chains.reduce((n, c) => n + (c.unsealed || 0), 0),
    link: '/audit-integrity',
  };
}
