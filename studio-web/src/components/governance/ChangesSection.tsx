import { useMemo, useState } from 'react'
import { AppLink, Marker, Section, To, tableWrap, when, type Level } from './parts'
import type { Changes, Integrity } from './types'

const OUTCOME_LEVEL: Record<string, Level> = { live: 'ok', failed: 'bad', 'in progress': 'warn', replaced: 'none' }

export function IntegrityBadge({ integrity }: { integrity: Integrity }) {
  const text = integrity.status === 'verified'
    ? `Audit chain verified${integrity.last_verified_age_days != null ? ` ${integrity.last_verified_age_days === 0 ? 'today' : `${integrity.last_verified_age_days}d ago`}` : ''}`
    : integrity.status === 'problems' ? `Audit chain: ${integrity.problems} problem${integrity.problems === 1 ? '' : 's'} found`
      : 'Audit chain not verified yet'
  return (
    <To href={integrity.link} title={integrity.last_verified_at ? `Last verification: ${when(integrity.last_verified_at)}, ${integrity.checked} rows` : undefined}>
      <span style={{ border: '1px solid var(--border)', borderRadius: 6, padding: '2px 8px', fontSize: '.8rem', display: 'inline-block' }}>
        <Marker level={integrity.status === 'verified' ? 'ok' : integrity.status === 'problems' ? 'bad' : 'warn'}>{text}</Marker>
      </span>
    </To>
  )
}

export function ChangesSection({ changes, integrity, days, onCsv }: { changes: Changes; integrity: Integrity; days: number; onCsv: () => void }) {
  const [category, setCategory] = useState<string>('')
  const rows = useMemo(() => (category ? changes.rows.filter(r => r.category === category) : changes.rows), [changes.rows, category])
  return (
    <Section
      id="changes"
      title={`Production changes, last ${days} days`}
      actions={<><IntegrityBadge integrity={integrity} /><button className="btn" onClick={onCsv}>Download CSV</button></>}
    >
      <p className="settings-hint" style={{ marginTop: 0 }}>
        Releases come from the release log; settings, secrets, approvals and auto-patch decisions from the audit log.
        {changes.truncated ? ` Showing the newest ${changes.shown} of ${changes.total}; the CSV holds the same rows.` : ''}
        {' '}Full history: <To href="/audit">Audit log</To>.
      </p>
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
        <button className={`btn${category === '' ? ' btn-primary' : ''}`} aria-pressed={category === ''} onClick={() => setCategory('')}>All {changes.total}</button>
        {changes.by_category.map(c => (
          <button key={c.key} className={`btn${category === c.key ? ' btn-primary' : ''}`} aria-pressed={category === c.key} disabled={c.count === 0} onClick={() => setCategory(c.key)}>
            {c.label} {c.count}
          </button>
        ))}
      </div>
      {rows.length === 0
        ? <p style={{ color: 'var(--dim)' }}>No production change in this window.</p>
        : (
          <div style={tableWrap}>
            <table>
              <thead><tr><th>When</th><th>App</th><th>What</th><th>Who</th><th>Outcome</th></tr></thead>
              <tbody>
                {rows.map(r => (
                  <tr key={`${r.source}-${r.source_id}`}>
                    <td style={{ whiteSpace: 'nowrap' }}>{when(r.time)}</td>
                    <td><AppLink app={r.app} tab={r.source === 'release' ? 'releases' : 'overview'} /></td>
                    <td>
                      {r.action}
                      {r.detail && <div style={{ color: 'var(--dim)', fontSize: '.8rem' }}>{r.detail}</div>}
                    </td>
                    <td>
                      {r.actor ? (r.actor.name || 'deleted user') : <span style={{ color: 'var(--dim)' }}>AppCrane (automatic)</span>}
                      {r.actor?.kind === 'agent' && <span className="tag" style={{ marginLeft: 6 }}>agent</span>}
                    </td>
                    <td>{r.outcome ? <Marker level={OUTCOME_LEVEL[r.outcome] || 'none'}>{r.outcome}</Marker> : <span style={{ color: 'var(--dim)' }}>recorded</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </Section>
  )
}
