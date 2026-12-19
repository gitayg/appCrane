import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { adminApi } from '../adminApi'
import { serverDate } from '../utils/serverDate'

type Severity = 'critical' | 'warning' | 'info'
interface Item {
  key: string
  area: string
  severity: Severity
  title: string
  detail?: string | null
  since?: string | null
  link?: string | null
  count?: number
}
interface State {
  generated_at: string
  items: Item[]
  counts: Record<Severity, number>
  digest: { enabled: boolean; hour: number }
}

const LABEL: Record<Severity, string> = { critical: 'Critical', warning: 'Warning', info: 'To review' }
const COLOR: Record<Severity, string> = { critical: 'var(--red)', warning: 'var(--amber, #b7791f)', info: 'var(--dim)' }
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e))

/** Platform admin: everything on this server waiting for a person, in one list. */
export function NeedsAttention() {
  const [state, setState] = useState<State | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const load = useCallback(() => {
    setLoading(true)
    adminApi.get<State>('/api/needs-attention')
      .then(s => { setState(s); setError('') })
      .catch(e => setError(errText(e)))
      .finally(() => setLoading(false))
  }, [])
  useEffect(() => { load() }, [load])

  const hour = state ? `${String(state.digest.hour).padStart(2, '0')}:00` : '08:00'
  return (
    <div className="container">
      <h2 style={{ margin: '0 0 6px' }}>Needs attention</h2>
      <p className="settings-hint">
        Everything on this server that waits for a person: apps that are down, security patches that need a decision,
        server memory and disk, failing background jobs, approvals and apps without an owner. Each line opens the page where it is dealt with.
        {state && (state.digest.enabled
          ? <> Platform admins get this list by e-mail every day at {hour} (server time) when it is not empty; turn it off for yourself under Settings &gt; Alerts, Background jobs.</>
          : <> The daily e-mail is off on this server.</>)}
      </p>
      {error && <p style={{ color: 'var(--red)' }}>{error}</p>}
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 12, flexWrap: 'wrap' }}>
        <button className="btn" disabled={loading} onClick={load}>{loading ? 'Checking...' : 'Refresh'}</button>
        {state && (
          <span style={{ color: 'var(--dim)', fontSize: '.85rem' }}>
            {(['critical', 'warning', 'info'] as Severity[]).filter(s => state.counts[s]).map(s => `${state.counts[s]} ${LABEL[s].toLowerCase()}`).join(', ') || 'Nothing open'}
            {' | '}as of {serverDate(state.generated_at).toLocaleString()}
          </span>
        )}
      </div>

      {state && state.items.length === 0 && <p>Nothing needs attention right now.</p>}
      {state && (['critical', 'warning', 'info'] as Severity[]).map(sev => {
        const group = state.items.filter(i => i.severity === sev)
        if (!group.length) return null
        return (
          <section key={sev} style={{ marginBottom: 20 }}>
            <h4 style={{ color: COLOR[sev], margin: '0 0 6px' }}>{LABEL[sev]} <span style={{ color: 'var(--dim)', fontWeight: 400 }}>· {group.length}</span></h4>
            <div style={{ border: '1px solid var(--border)', borderRadius: 8 }}>
              {group.map((i, n) => (
                <div key={i.key} style={{ display: 'flex', gap: 12, padding: '10px 12px', borderTop: n ? '1px solid var(--border)' : 'none', alignItems: 'baseline' }}>
                  <span style={{ minWidth: 130, fontSize: '.75rem', color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.03em' }}>{i.area}</span>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontWeight: 600 }}>{i.title}</div>
                    {i.detail && <div style={{ fontSize: '.82rem', color: 'var(--dim)', marginTop: 2, overflowWrap: 'anywhere' }}>{i.detail}</div>}
                    {i.since && <div style={{ fontSize: '.75rem', color: 'var(--dim)', marginTop: 2 }}>Since {serverDate(i.since).toLocaleString()}</div>}
                  </div>
                  {i.link && <Link className="btn" to={i.link} style={{ whiteSpace: 'nowrap' }}>Open</Link>}
                </div>
              ))}
            </div>
          </section>
        )
      })}
    </div>
  )
}
