import { useCallback, useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { TableScroll } from '../components/TableScroll'
import { memory, monthName, size, usd, type CostRow } from '../lib/costs'

interface Totals { ai_app_usd: number; ai_build_usd: number; hosting_usd: number | null; total_usd: number }
interface Data {
  month: string; running: boolean; months: string[]; server_monthly_usd: number | null; measured_since: string | null
  apps: CostRow[]; totals: Totals; teams: ({ team: string | null; apps: number } & Totals)[]
}

const num: React.CSSProperties = { textAlign: 'right', whiteSpace: 'nowrap', padding: '8px 10px', fontVariantNumeric: 'tabular-nums' }
const cell: React.CSSProperties = { padding: '8px 10px', verticalAlign: 'top' }
const card: React.CSSProperties = { padding: 16, background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 10, marginBottom: 14 }
const dim: React.CSSProperties = { color: 'var(--dim)', fontSize: '.8rem' }
const line: React.CSSProperties = { borderTop: '1px solid var(--border)' }

/** /costs: what each app and team costs in a month. Platform admins. */
export function Costs() {
  const [data, setData] = useState<Data | null>(null)
  const [month, setMonth] = useState('')
  const [by, setBy] = useState<'apps' | 'teams'>('apps')
  const [price, setPrice] = useState('')
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)
  const [editing, setEditing] = useState<{ slug: string; team: string } | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    adminApi.get<Data>(`/api/admin/costs${month ? `?month=${month}` : ''}`)
      .then(d => { setData(d); setPrice(d.server_monthly_usd === null ? '' : String(d.server_monthly_usd)) })
      .catch(e => setMsg({ text: (e as { status?: number }).status === 403 ? 'Only platform admins can see costs.' : (e as Error).message, ok: false }))
  }, [month])
  useEffect(() => { load() }, [load])

  async function run(fn: () => Promise<unknown>, text: string) {
    setBusy(true); setMsg(null)
    try { await fn(); setMsg({ text, ok: true }); setEditing(null); load() } catch (e) { setMsg({ text: (e as Error).message, ok: false }) } finally { setBusy(false) }
  }
  async function csv() {
    try {
      const url = URL.createObjectURL(new Blob([await adminApi.getText(`/api/admin/costs.csv?month=${data!.month}`)], { type: 'text/csv' }))
      const a = document.createElement('a')
      a.href = url; a.download = `app-costs-${data!.month}.csv`; a.click(); URL.revokeObjectURL(url)
    } catch (e) { setMsg({ text: (e as Error).message, ok: false }) }
  }

  const hosting = data?.server_monthly_usd != null
  const unpriced = data?.apps.reduce((n, a) => n + a.ai_unpriced, 0) ?? 0
  const amounts = (t: Totals) => <><td style={{ ...num, fontWeight: 600 }}>{usd(t.total_usd)}</td><td style={num}>{usd(t.ai_app_usd)}</td><td style={num}>{usd(t.ai_build_usd)}</td>{hosting && <td style={num}>{usd(t.hosting_usd)}</td>}</>
  const heads = <><th style={num}>Total</th><th style={num}>AI in the app</th><th style={num}>Building with AI</th>{hosting && <th style={num}>Server share</th>}</>
  const teamNames = [...new Set(data?.teams.map(t => t.team).filter((t): t is string => !!t))]

  return (
    <div className="container">
      <h2 style={{ marginTop: 0 }}>Costs</h2>
      <p style={{ ...dim, fontSize: '.85rem', margin: '0 0 14px' }}>
        What each app costs in a month. AI amounts are estimates at the providers' list prices; with a Claude subscription nobody is billed for them.
      </p>
      {msg && <div className="am-card" role="status" style={{ ...card, color: msg.ok ? 'var(--green)' : 'var(--red)' }}>{msg.text}</div>}
      {!data && !msg && <div style={{ color: 'var(--dim)' }}>Loading...</div>}
      {data && (
        <>
          <form className="am-card" style={{ ...card, fontSize: '.85rem' }} onSubmit={e => { e.preventDefault(); void run(() => adminApi.put('/api/admin/costs/settings', { server_monthly_usd: price.trim() ? Number(price) : null }), price.trim() ? 'Saved. The price is split over the apps below.' : 'Saved. The server price is not counted.') }}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <label htmlFor="server-price">This server costs US$</label>
              <input id="server-price" className="am-input" style={{ width: 110 }} type="number" min={0.01} step="any" inputMode="decimal" value={price} placeholder="0" onChange={e => setPrice(e.target.value)} />
              <span>a month</span>
              <button className="btn btn-sm btn-dim" disabled={busy || price === (data.server_monthly_usd === null ? '' : String(data.server_monthly_usd))}>Save</button>
            </div>
            <p style={{ ...dim, margin: '8px 0 0' }}>
              Optional. The price is split over all apps, half by the memory each used over the month and half by disk, and applies to every month shown. Database servers are shared, so what they use is not in an app's own numbers.
            </p>
          </form>
          <div className="am-card" style={card}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
              <select className="am-input" style={{ width: 'auto' }} aria-label="Month" value={data.month} onChange={e => setMonth(e.target.value)}>{data.months.map(m => <option key={m} value={m}>{monthName(m)}</option>)}</select>
              {(['apps', 'teams'] as const).map(k => <button key={k} className={'btn btn-sm' + (by === k ? ' btn-accent' : '')} aria-pressed={by === k} onClick={() => setBy(k)}>{k === 'apps' ? 'By app' : 'By team'}</button>)}
              <button className="btn btn-sm btn-dim" onClick={csv}>Download CSV</button>
              <span style={dim}>{data.running ? 'So far this month' : ''}{data.measured_since && data.measured_since.slice(0, 7) === data.month ? `${data.running ? '. ' : ''}Memory measured since ${data.measured_since}` : ''}</span>
            </div>
            {by === 'apps' ? (
              <TableScroll>
                <table style={{ width: '100%', fontSize: '.85rem', borderCollapse: 'collapse' }}>
                  <thead><tr style={{ color: 'var(--dim)' }}><th style={{ ...cell, textAlign: 'left' }}>App</th>{heads}<th style={num}>Memory, average</th><th style={num}>Disk</th><th style={{ ...cell, textAlign: 'left' }}>Team</th></tr></thead>
                  <tbody>
                    {data.apps.map(a => (
                      <tr key={a.slug} style={line}>
                        <td style={cell}><a style={{ color: 'var(--accent)' }} href={`/app?slug=${encodeURIComponent(a.slug)}`}>{a.name}</a>{a.owner && <div style={dim}>{a.owner}</div>}</td>
                        {amounts(a)}<td style={num}>{memory(a.mem_avg_mb)}</td><td style={num}>{size(a.disk_bytes)}</td>
                        <td style={cell}>{editing?.slug === a.slug ? (
                          <form style={{ display: 'flex', gap: 6 }} onSubmit={e => { e.preventDefault(); void run(() => adminApi.put(`/api/admin/costs/teams/${encodeURIComponent(a.slug)}`, { team: editing.team.trim() || null }), `Saved the team of ${a.name}.`) }}>
                            <input className="am-input" autoFocus maxLength={60} style={{ width: 130 }} list="cost-teams" aria-label={`Team of ${a.name}`} placeholder="Owner's department" value={editing.team} onChange={e => setEditing({ slug: a.slug, team: e.target.value })} />
                            <button className="btn btn-xs btn-accent" disabled={busy}>Save</button>
                            <button type="button" className="btn btn-xs" onClick={() => setEditing(null)}>Cancel</button>
                          </form>
                        ) : <button className="btn btn-xs btn-dim" title={a.team_set ? 'Set here' : "The owner's department"} aria-label={`Change the team of ${a.name}`} onClick={() => setEditing({ slug: a.slug, team: a.team_set ? a.team ?? '' : '' })}>{a.team || 'Set a team'}</button>}</td>
                      </tr>
                    ))}
                    <tr style={{ ...line, fontWeight: 600 }}><td style={cell}>All apps</td>{amounts(data.totals)}<td colSpan={3} /></tr>
                  </tbody>
                </table>
              </TableScroll>
            ) : (
              <TableScroll>
                <table style={{ width: '100%', fontSize: '.85rem', borderCollapse: 'collapse' }}>
                  <thead><tr style={{ color: 'var(--dim)' }}><th style={{ ...cell, textAlign: 'left' }}>Team</th><th style={num}>Apps</th>{heads}</tr></thead>
                  <tbody>
                    {data.teams.map(t => <tr key={t.team ?? ''} style={line}><td style={cell}>{t.team || <span style={dim}>No team</span>}</td><td style={num}>{t.apps}</td>{amounts(t)}</tr>)}
                    <tr style={{ ...line, fontWeight: 600 }}><td style={cell}>All teams</td><td style={num}>{data.apps.length}</td>{amounts(data.totals)}</tr>
                  </tbody>
                </table>
              </TableScroll>
            )}
            <datalist id="cost-teams">{teamNames.map(t => <option key={t} value={t} />)}</datalist>
            <p style={{ ...dim, margin: '10px 0 0' }}>
              {by === 'teams' || !data.apps.some(a => a.team) ? "An app's team is its owner's department, unless you set one here. " : ''}Deleted apps are not listed.{unpriced ? ` ${unpriced} AI requests used a model with no known price and are not counted.` : ''}
            </p>
          </div>
        </>
      )}
    </div>
  )
}
