import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { useFlash } from '../formHelpers'

type Mode = 'off' | 'observe' | 'enforce'
type Row = { kind: string; app: string; host: string; port: number; decision: 'allowed' | 'refused'; mode: string; reason: string | null; hits: number; first_seen: string; last_seen: string }
type Group = { kind: string; app: string | null; allowed: number; refused: number; destinations: Row[] }
type Check = { network: string; proxy: string; reachable: boolean; checked_at: string }
type View = { mode: Mode; allowlist: string[]; retention_days: number; max_rows: number; takes_effect: string; proxy_checks: Check[] }
type Log = View & { groups: Group[]; rows: number }

const LABELS: Record<Mode, string> = {
  off: 'Off (no proxy, nothing logged)',
  observe: 'Observe (log destinations, refuse nothing)',
  enforce: 'Enforce (allow-list only)',
}

/**
 * Platform setting egress_coder_mode (/api/egress/coder): outbound control for
 * the coder, Ask, Crew, AppStudio agent runs and the npm install helper, and
 * the destinations the egress proxy logged for them (/api/egress/coder/log).
 */
export function CoderEgressCard() {
  const [view, setView] = useState<Log | null>(null)
  const [choice, setChoice] = useState<Mode>('observe')
  const [saved, flashSaved] = useFlash()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function load() {
    const r = await adminApi.get<Log>('/api/egress/coder/log')
    setView(r); setChoice(r.mode)
  }

  useEffect(() => { load().catch(() => {}) }, [])

  async function save() {
    setBusy(true); setError(null)
    try {
      await adminApi.put<View>('/api/egress/coder', { mode: choice })
      await load()
      flashSaved()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Save failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="setting-card">
      <h3>Coder outbound access</h3>
      <p>
        Controls where the containers that run AI-written code or hold a Claude login can connect: the coder, Ask,
        Crew, AppStudio agent runs and its npm install. <b>Observe</b> logs each destination reached through the
        egress proxy and blocks nothing; a tool that ignores the proxy settings is not seen. <b>Enforce</b> removes
        the direct route, so only the list below and each app's own egress grants are reachable.
      </p>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6, flexWrap: 'wrap' }}>
        <label htmlFor="coder-egress-mode" style={{ fontSize: '.82rem', color: 'var(--dim)', minWidth: 150 }}>Mode</label>
        <select style={{ maxWidth: '100%' }} id="coder-egress-mode" value={choice} onChange={e => setChoice(e.target.value as Mode)}>
          {(Object.keys(LABELS) as Mode[]).map(m => <option key={m} value={m}>{LABELS[m]}</option>)}
        </select>
        <button className="btn btn-accent" onClick={save} disabled={busy || !view || choice === view.mode}>{busy ? 'Saving...' : 'Save'}</button>
        {saved && <span className="saved-msg">Saved</span>}
      </div>
      {view && <p style={{ fontSize: '.78rem', color: 'var(--dim)' }}>Applies: {view.takes_effect}.</p>}
      {view && view.proxy_checks.filter(c => !c.reachable).map(c => (
        <p key={c.network} style={{ fontSize: '.8rem', color: 'var(--yellow, #f59e0b)' }}>
          The egress proxy (<code>{c.proxy}</code>) does not answer from the <code>{c.network}</code> network, checked {c.checked_at}:
          observe runs without it and enforce refuses to start containers. A host firewall that drops incoming connections
          by default needs that TCP port allowed on the container bridges.
        </p>
      ))}
      {view && (
        <p style={{ fontSize: '.78rem', color: 'var(--dim)' }}>
          Allowed in enforce: {view.allowlist.map(h => <code key={h} style={{ marginRight: 6, display: 'inline-block', maxWidth: '100%', overflowWrap: 'anywhere' }}>{h}</code>)}
        </p>
      )}
      {view && (
        <div style={{ fontSize: '.82rem', marginTop: 6 }}>
          <div style={{ color: 'var(--dim)' }}>
            Logged destinations (kept {view.retention_days} days, at most {view.max_rows} rows):
            {view.groups.length === 0 && ' none yet.'}
          </div>
          {view.groups.map(g => (
            <details key={`${g.kind}|${g.app || ''}`} style={{ marginTop: 4 }}>
              <summary>
                <code>{g.kind}</code> {g.app ? <code>{g.app}</code> : <span style={{ color: 'var(--dim)' }}>(no app)</span>}
                {' '}{g.allowed} allowed{g.refused > 0 && <span style={{ color: 'var(--red)' }}>, {g.refused} refused</span>}
              </summary>
              <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', fontSize: '.78rem', marginTop: 4 }}>
                <thead><tr><th align="left">Destination</th><th align="left">Verdict</th><th align="right">Hits</th><th align="left">Last seen</th></tr></thead>
                <tbody>
                  {g.destinations.map(d => (
                    <tr key={`${d.host}:${d.port}:${d.decision}`}>
                      <td><code>{d.host}:{d.port}</code></td>
                      <td style={{ color: d.decision === 'refused' ? 'var(--red)' : undefined }}>{d.decision}{d.reason ? ` (${d.reason})` : ''}</td>
                      <td align="right">{d.hits}</td>
                      <td>{d.last_seen}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            </details>
          ))}
        </div>
      )}
      {error && <div style={{ fontSize: '.82rem', color: 'var(--red)', marginTop: 6 }}>{error}</div>}
    </div>
  )
}
