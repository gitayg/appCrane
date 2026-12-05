// 7. Ownership: the same counts the Ownership page reports (ownershipSummary).

import { ownershipSummary } from '../../ownership/report.js';
import { dormantAfterDays } from '../../ownership/state.js';
import { item } from '../item.js';

export function ownershipSection(db, { now }) {
  const s = ownershipSummary(db, { now });
  const days = dormantAfterDays(db);
  const src = 'ownership/report.ownershipSummary';
  return [
    item({ id: 'ownership.owned', label: 'Apps with an active owner', source: src, value: `${s.owned} of ${s.apps}`, status: 'info' }),
    item({
      id: 'ownership.orphaned', label: 'Apps without an active owner', source: src, value: String(s.orphaned),
      status: s.orphaned ? 'attention' : 'ok',
    }),
    item({
      id: 'ownership.dormant', label: `Apps whose owners have not acted for ${days} days`, source: `${src} + ownership/state.dormantAfterDays`,
      value: String(s.dormant), status: s.dormant ? 'attention' : 'ok',
    }),
    item({ id: 'ownership.single_owner', label: 'Apps with a single active owner', source: src, value: String(s.single_owner), status: 'info' }),
  ];
}
