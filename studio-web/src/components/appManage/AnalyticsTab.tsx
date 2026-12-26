import { useEffect, useState } from 'react'
import { adminApi } from '../../adminApi'
import { TableScroll } from '../TableScroll'
import { AnalyticsChart, type AnalyticsDay } from './AnalyticsChart'
import { errText, fmtNum } from './format'
import { ENVS, ENV_LABEL, type EnvName, type ManageCtx } from './types'

// Traffic and real-user page speed (GET /api/apps/:slug/analytics), reported by
// /__appcrane/analytics.js on the app's own pages. Page paths and referring
// hosts come from visitors' browsers: shown as text, never as links.

type Rating = 'good' | 'needs-improvement' | 'poor'
interface Row { value: string; views: number }
interface Vital {
  metric: string; unit: string; limits: { good: number; poor: number }
  p75: number | null; rating: Rating | null; samples: number
  counts: { good: number; needs_improvement: number; poor: number }
  by_device: Record<string, { p75: number; rating: Rating; samples: number } | null>
}
interface Resp {
  env: EnvName; days: number; retention_days: number; first_day: string | null
  summary: { views: number; visitors_per_day: number | null }
  daily: AnalyticsDay[]; pages: Row[]; referrers: Row[]; devices: Row[]; vitals: Vital[]
  aggregates_only: boolean; script_tag: string
}

const RANGES = [7, 30, 90]
/** Below this many page loads a p75 swings on a single visitor. */
const FEW_SAMPLES = 20

const RATING: Record<Rating, { cls: string; icon: string; text: string }> = {
  good: { cls: 'ok', icon: '●', text: 'Good' },
  'needs-improvement': { cls: 'warn', icon: '▲', text: 'Needs improvement' },
  poor: { cls: 'bad', icon: '■', text: 'Poor' },
}
const VITAL_NAME: Record<string, { title: string; what: string }> = {
  LCP: { title: 'Largest Contentful Paint', what: 'when the main content is visible' },
  INP: { title: 'Interaction to Next Paint', what: 'how fast the page reacts to a click or key' },
  CLS: { title: 'Cumulative Layout Shift', what: 'how much the page jumps while in use' },
  FCP: { title: 'First Contentful Paint', what: 'when anything is visible' },
  TTFB: { title: 'Time to First Byte', what: 'how fast the server starts answering' },
}
const DEVICE_LABEL: Record<string, string> = { desktop: 'Desktop', tablet: 'Tablet', mobile: 'Phone' }
const VALUE_LABEL: Record<string, string> = { '(direct)': 'Direct or unknown', '(other)': 'Other', ...DEVICE_LABEL }

function fmtVital(v: { unit: string }, x: number): string {
  if (!v.unit) return String(Number(x.toFixed(3)))
  return x >= 1000 ? `${Number((x / 1000).toFixed(2))} s` : `${Math.round(x)} ms`
}

function ScriptLine({ tag }: { tag: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="am2-row" style={{ flexWrap: 'nowrap' }}>
      <code className="am2-an-code">{tag}</code>
      <button className="btn btn-xs" onClick={() => navigator.clipboard.writeText(tag).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500) }).catch(() => {})}>{copied ? 'Copied ✓' : 'Copy'}</button>
    </div>
  )
}

function TopList({ title, rows, total, empty }: { title: string; rows: Row[]; total: number; empty: string }) {
  const top = Math.max(1, ...rows.map(r => r.views))
  return (
    <div className="am-card">
      <h3>{title}</h3>
      {rows.length === 0 ? <div className="am2-dim am2-small">{empty}</div> : (
        <ul className="am2-an-list">
          {rows.map(r => (
            <li key={r.value} title={`${VALUE_LABEL[r.value] || r.value}: ${fmtNum(r.views)} (${total ? Math.round((100 * r.views) / total) : 0}%)`}>
              <span className="name">{VALUE_LABEL[r.value] || r.value}</span><span className="num">{fmtNum(r.views)}</span>
              <span className="bar"><i style={{ width: `${(100 * r.views) / top}%` }} /></span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function VitalCard({ v }: { v: Vital }) {
  const name = VITAL_NAME[v.metric] || { title: v.metric, what: '' }
  const r = v.rating && RATING[v.rating]
  const share = (n: number) => Math.round((100 * n) / v.samples)
  const parts = [
    { k: 'Good', n: v.counts.good, color: 'var(--green)' },
    { k: 'Needs improvement', n: v.counts.needs_improvement, color: 'var(--yellow)' },
    { k: 'Poor', n: v.counts.poor, color: 'var(--red)' },
  ].filter(p => p.n > 0)
  const shares = parts.map(p => `${p.k} ${share(p.n)}%`).join(', ')
  return (
    <div className="am-card am2-an-vital">
      <h3 title={name.what}>{name.title} <span className="am2-dim">({v.metric})</span></h3>
      {v.p75 === null || !r ? <div className="am2-dim am2-small">No measurements in this range.</div> : (
        <>
          <div className="am2-row"><span className="big">{fmtVital(v, v.p75)}</span><span className={`am2-pill ${r.cls}`}><span aria-hidden="true">{r.icon}</span>{r.text}</span></div>
          <div className="split" role="img" aria-label={shares} title={shares}>
            {parts.map(p => <i key={p.k} style={{ flexGrow: p.n, background: p.color }} />)}
          </div>
          <div className="am2-dim am2-small">{shares}</div>
          <div className="am2-dim am2-small">
            {Object.entries(v.by_device).filter(([, d]) => d).map(([k, d]) => `${DEVICE_LABEL[k] || k} ${fmtVital(v, d!.p75)}`).join(' · ')}
          </div>
          <div className="am2-dim am2-small">{fmtNum(v.samples)} page load{v.samples === 1 ? '' : 's'}{v.samples < FEW_SAMPLES ? ': too few to rely on' : ''}</div>
        </>
      )}
      <div className="am2-dim am2-small">{name.what[0]?.toUpperCase()}{name.what.slice(1)}. Good up to {fmtVital(v, v.limits.good)}, poor above {fmtVital(v, v.limits.poor)}.</div>
    </div>
  )
}

export function AnalyticsTab({ ctx }: { ctx: ManageCtx }) {
  const { slug, reload } = ctx
  const [env, setEnv] = useState<EnvName>('production')
  const [days, setDays] = useState(30)
  const [data, setData] = useState<Resp | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    adminApi.get<Resp>(`/api/apps/${encodeURIComponent(slug)}/analytics?env=${env}&days=${days}`)
      .then(r => { if (!cancelled) { setData(r); setError('') } })
      .catch(e => { if (!cancelled) setError(errText(e)) })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [slug, env, days, reload])

  const total = data?.summary.views ?? 0
  return (
    <div className="am2-an">
      <div className="am2-toolbar">
        <select className="am2-input" aria-label="Range" value={days} onChange={e => setDays(Number(e.target.value))}>
          {RANGES.map(n => <option key={n} value={n}>Last {n} days</option>)}
        </select>
        <select className="am2-input" aria-label="Environment" value={env} onChange={e => setEnv(e.target.value as EnvName)}>
          {ENVS.map(e => <option key={e} value={e}>{ENV_LABEL[e]}</option>)}
        </select>
      </div>
      {error ? <div className="am-card" style={{ color: 'var(--red)' }}>{error}</div> : !data ? <div className="am2-empty">Loading…</div> : (
        <div style={{ opacity: loading ? 0.5 : 1 }}>
          {data.first_day === null ? (
            <div className="am-card">
              <h3>No page views from {ENV_LABEL[data.env].toLowerCase()} yet</h3>
              <p className="am2-an-p">To see page views, referrers and page speed as visitors get it, add this line to the {'<head>'} of every page and deploy. It is the same line for production, sandbox and a custom domain.</p>
              <ScriptLine tag={data.script_tag} />
              <p className="am2-an-p am2-dim">It sets no cookie and reports no user, address or query string. To count a browser once a day, it keeps today's date in that browser. The numbers appear here within a minute of the first visit.</p>
            </div>
          ) : (
            <>
              <div className="am-card">
                <div className="am2-an-tiles">
                  <div><div className="k">Page views</div><div className="v">{fmtNum(total)}</div></div>
                  <div><div className="k">Visitors per day, average</div><div className="v">{fmtNum(data.summary.visitors_per_day, 1)}</div></div>
                </div>
                <AnalyticsChart daily={data.daily} />
                <p className="am2-an-p am2-dim">A visitor is one browser on one day (UTC). The same person on two devices, or in a private window, counts twice, and someone who comes back tomorrow counts again, so days do not add up to people.</p>
                <details className="am2-an-details">
                  <summary>Show as a table</summary>
                  <TableScroll><table>
                    <thead><tr><th>Day (UTC)</th><th>Page views</th><th>Visitors</th></tr></thead>
                    <tbody>{[...data.daily].reverse().map(d => <tr key={d.day}><td>{d.day}</td><td>{fmtNum(d.views)}</td><td>{fmtNum(d.visitors)}</td></tr>)}</tbody>
                  </table></TableScroll>
                </details>
              </div>
              <div className="am2-an-grid">
                <TopList title="Top pages" rows={data.pages} total={total} empty="No page views in this range." />
                <TopList title="Referrers" rows={data.referrers} total={data.referrers.reduce((n, r) => n + r.views, 0)} empty="No visits from outside the app in this range." />
                <TopList title="Devices" rows={data.devices} total={total} empty="No page views in this range." />
              </div>
              <div className="am2-section">Page speed, 75th percentile: three of four page loads were at least this fast</div>
              <div className="am2-an-grid">{data.vitals.map(v => <VitalCard key={v.metric} v={v} />)}</div>
              <details className="am2-an-details am2-dim">
                <summary>About these numbers</summary>
                <p className="am2-an-p">Reported by visitors' browsers through the script below, so ad blockers can hide visits and anyone who can open the app can send false ones. Safari and Firefox do not report every speed metric. Kept for {data.retention_days} days.{data.aggregates_only ? ' This app shows counts only, so pages and referrers with fewer than 5 views are under Other.' : ''}</p>
                <ScriptLine tag={data.script_tag} />
              </details>
            </>
          )}
        </div>
      )}
    </div>
  )
}
