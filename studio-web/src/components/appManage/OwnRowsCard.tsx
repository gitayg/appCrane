import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { errText } from './format'

type Status = 'protected' | 'owner_free' | 'open' | 'locked' | 'none'
interface Table { table: string; status: Status; person_columns: string[] }
interface Rows { env: string; available: boolean; shared_with_production?: boolean; tables: Table[]; unprotected?: string[] }

const SAYS: Record<Status, [string, string]> = {
  protected: ['ok', 'Own rows only'],
  owner_free: ['warn', 'Has a rule, but the main database login is not held by it'],
  open: ['warn', 'Has a rule that lets everybody read every row'],
  locked: ['warn', 'Rules are on and none is set, so nobody gets a row'],
  none: ['', 'No rule: up to the app'],
}

/** Which tables keep people to their own rows (services/rowProtection.js). Hidden without an AppCrane Postgres. */
export function OwnRowsCard({ slug, reload }: { slug: string; reload: number }) {
  const [env, setEnv] = useState<'production' | 'sandbox'>('production')
  const [r, setR] = useState<Rows | null>(null)
  const [err, setErr] = useState('')
  const [any, setAny] = useState(false)
  useEffect(() => {
    let alive = true
    setR(null); setErr('')
    adminApi.get<Rows>(`/api/apps/${encodeURIComponent(slug)}/row-protection?env=${env}`)
      .then(x => { if (alive) { setR(x); if (x.available) setAny(true) } })
      .catch(e => { if (alive) { setErr(errText(e)); setAny(true) } })
    return () => { alive = false }
  }, [slug, env, reload])
  if (!any && (!r || !r.available) && env === 'production') return null

  const tables = [...(r?.tables || [])].sort((a, b) => Number(!!b.person_columns.length) - Number(!!a.person_columns.length))
  const left = r?.unprotected?.length || 0
  return (
    <div className="am-card">
      <div className="am2-row" style={{ marginBottom: 6 }}>
        <h3 style={{ margin: 0, flex: 1 }}>Who gets which rows</h3>
        <select className="am2-input" value={env} onChange={e => setEnv(e.target.value as typeof env)} aria-label="Environment">
          <option value="production">production</option><option value="sandbox">sandbox</option>
        </select>
      </div>
      <p className="am2-small am2-dim" style={{ margin: '0 0 10px' }}>
        A rule in the database keeps each person to their own rows even when the app's code has a mistake. AppCrane reads table names and rules here, never the rows.
      </p>
      {err ? <div className="am2-small am2-dim">{err}</div> : !r ? <div className="am2-dim">Loading…</div> : !r.available ? <div className="am2-small am2-dim">No Postgres database from AppCrane in {env}.</div> : tables.length === 0 ? <div className="am2-small am2-dim">No tables yet.</div> : (
        <>
          {left > 0 && <p style={{ margin: '0 0 10px' }}><strong>{left} {left === 1 ? 'table seems' : 'tables seem'} to hold people's own rows without a rule.</strong> If {left === 1 ? 'it is' : 'they are'} not meant to be shared, ask your agent: "Use Only my rows from the AppCrane guide for {r.unprotected!.slice(0, 3).join(', ')}{left > 3 ? ' and the others' : ''}."</p>}
          <div className="am2-table-wrap" style={{ maxHeight: 320, overflowY: 'auto' }}>
            <table className="am2-table" style={{ minWidth: 0 }} aria-label="Tables and their row rules">
              <thead><tr><th scope="col">Table</th><th scope="col">Rows</th></tr></thead>
              <tbody>{tables.map(t => (
                <tr key={t.table}>
                  <td style={{ overflowWrap: 'anywhere' }}>{t.table}{t.person_columns.length > 0 && <div className="am2-small am2-dim">by {t.person_columns.join(', ')}</div>}</td>
                  <td>{t.status === 'none' && !t.person_columns.length ? <span className="am2-small am2-dim">Shared</span> : <span className={`am2-pill ${t.status === 'none' ? 'warn' : SAYS[t.status][0]}`} style={{ whiteSpace: 'normal', borderRadius: 10 }}>{SAYS[t.status][1]}</span>}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </>
      )}
    </div>
  )
}
