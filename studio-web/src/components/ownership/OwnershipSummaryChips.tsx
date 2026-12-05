import type { OwnershipState, OwnershipSummary } from './reportTypes'
import { STATE_COLOR } from './reportTypes'

export type ReportFilter = 'all' | OwnershipState | 'single_owner'

const CHIPS: { id: ReportFilter; label: string; count: (s: OwnershipSummary) => number; color?: string }[] = [
  { id: 'all', label: 'All apps', count: s => s.apps },
  { id: 'owned', label: 'Owned', count: s => s.owned, color: STATE_COLOR.owned },
  { id: 'dormant', label: 'Owners inactive', count: s => s.dormant, color: STATE_COLOR.dormant },
  { id: 'orphaned', label: 'No owner', count: s => s.orphaned, color: STATE_COLOR.orphaned },
  { id: 'single_owner', label: 'Single owner', count: s => s.single_owner },
]

/** Summary counts; each chip also filters the table. */
export function OwnershipSummaryChips({ summary, filter, onFilter }: {
  summary: OwnershipSummary
  filter: ReportFilter
  onFilter: (f: ReportFilter) => void
}) {
  return (
    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }} role="group" aria-label="Filter by state">
      {CHIPS.map(c => {
        const on = filter === c.id
        return (
          <button
            key={c.id}
            type="button"
            className={`btn btn-sm ${on ? '' : 'btn-dim'}`}
            aria-pressed={on}
            onClick={() => onFilter(c.id)}
            style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}
          >
            {c.color && <span aria-hidden style={{ width: 8, height: 8, borderRadius: 4, background: c.color, display: 'inline-block' }} />}
            {c.label}
            <strong>{c.count(summary)}</strong>
          </button>
        )
      })}
    </div>
  )
}
